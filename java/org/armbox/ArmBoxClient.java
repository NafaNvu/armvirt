package org.armbox;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Thin process-based client for the ArmBox command line (ArmBox 0.6).
 *
 * It only starts the native {@code armbox} binary and returns its output, so it uses nothing but java.base
 * (ProcessBuilder exists on Android too). It contains no virtualization logic and does not make /dev/kvm
 * accessible to an Android app: SELinux decides that, not this class.
 *
 * Tested on a desktop JVM against the real binary (see tests/java.rs). NOT tested on Android.
 */
public final class ArmBoxClient {
    /** Result of one invocation. */
    public static final class Result {
        public final int exitCode;
        public final String stdout;
        public final String stderr;

        Result(int exitCode, String stdout, String stderr) {
            this.exitCode = exitCode;
            this.stdout = stdout;
            this.stderr = stderr;
        }

        public boolean ok() {
            return exitCode == 0;
        }
    }

    private final String binary;
    private final Map<String, String> env;
    private final long timeoutSeconds;

    /**
     * @param binary         path of the armbox executable
     * @param env            extra environment (e.g. ARMBOX_HOME); may be null
     * @param timeoutSeconds per-command time limit
     */
    public ArmBoxClient(String binary, Map<String, String> env, long timeoutSeconds) {
        if (binary == null || binary.isEmpty()) {
            throw new IllegalArgumentException("binary");
        }
        this.binary = binary;
        this.env = env;
        this.timeoutSeconds = timeoutSeconds;
    }

    /** Runs {@code armbox args...}. Never throws for a non-zero exit; throws IOException if it cannot run or times out. */
    public Result run(String... args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>();
        cmd.add(binary);
        for (String a : args) {
            cmd.add(a);
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        if (env != null) {
            pb.environment().putAll(env);
        }
        Process p = pb.start();
        p.getOutputStream().close();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        Thread t1 = pump(p.getInputStream(), out);
        Thread t2 = pump(p.getErrorStream(), err);
        if (!p.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new IOException("armbox " + String.join(" ", args) + " timed out after " + timeoutSeconds + " s");
        }
        t1.join();
        t2.join();
        return new Result(p.exitValue(), out.toString("UTF-8"), err.toString("UTF-8"));
    }

    private static Thread pump(InputStream in, ByteArrayOutputStream to) {
        Thread t = new Thread(() -> {
            byte[] buf = new byte[8192];
            try {
                int n;
                while ((n = in.read(buf)) > 0) {
                    synchronized (to) {
                        to.write(buf, 0, n);
                    }
                }
            } catch (IOException ignored) {
                // stream closed: process ended
            }
        });
        t.setDaemon(true);
        t.start();
        return t;
    }

    public String version() throws IOException, InterruptedException {
        return require(run("version")).trim();
    }

    public List<String> listVms() throws IOException, InterruptedException {
        List<String> names = new ArrayList<>();
        for (String line : require(run("list")).split("\n")) {
            String s = line.trim();
            if (!s.isEmpty() && !s.startsWith("no VMs")) {
                names.add(s.split("\\s+")[0]);
            }
        }
        return names;
    }

    /** `armbox validate --json` (exit code 1 = a check FAILED; the JSON is still returned). */
    public String validateJson() throws IOException, InterruptedException {
        Result r = run("validate", "--json");
        if (r.exitCode > 1) {
            throw new IOException(r.stderr.trim());
        }
        return r.stdout;
    }

    public String guestInfo(String vm) throws IOException, InterruptedException {
        return require(run("guest", vm, "info"));
    }

    public void snapshotCreate(String vm, String name) throws IOException, InterruptedException {
        require(run("snapshot", vm, "create", name));
    }

    public void snapshotRestore(String vm, String name) throws IOException, InterruptedException {
        require(run("snapshot", vm, "restore", name));
    }

    private static String require(Result r) throws IOException {
        if (!r.ok()) {
            throw new IOException(r.stderr.trim().isEmpty() ? r.stdout.trim() : r.stderr.trim());
        }
        return r.stdout;
    }
}
