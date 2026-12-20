package org.armbox.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.app.AlertDialog;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import android.os.Build;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.HashMap;
import java.util.Map;
import org.armbox.ArmBoxClient;

/**
 * Minimal front end: runs the bundled native `armbox` binary and shows its output. It contains no
 * virtualization logic. Android does not give apps access to /dev/kvm, so what this can show is native
 * information (`hw`, `validate`, `bench`) and what the binary can do without KVM (TCG emulation needs a QEMU
 * binary, which this APK does NOT bundle).
 *
 * Built by CI (GitHub Actions). 0.6.1 was installed and ran on a real phone; the 0.6.2 additions (diagnostics, full report, share) are new.
 */
public class MainActivity extends Activity {
    private TextView out;
    private ArmBoxClient client;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        File bin = new File(getApplicationInfo().nativeLibraryDir, "libarmbox.so");
        File home = new File(getFilesDir(), "armbox");
        home.mkdirs();
        Map<String, String> env = new HashMap<>();
        env.put("ARMBOX_HOME", home.getAbsolutePath());
        env.put("HOME", getFilesDir().getAbsolutePath());
        // Apps cannot write to /data/local/tmp (the default temp dir on Android); use the app cache.
        env.put("TMPDIR", getCacheDir().getAbsolutePath());
        client = new ArmBoxClient(bin.getAbsolutePath(), env, 300);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (8 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);
        String[][] actions = {
            {"Full report (run this)", "@report"},
            {"Version", "version"},
            {"Hardware (hw)", "hw"},
            {"Validate", "validate"},
            {"Compat", "compat"},
            {"Modes (native/proot/qemu/pi)", "modes"},
            {"List VMs", "list"},
            {"Bench integ (8 MiB)", "bench integ --mb 8"},
        };
        for (String[] a : actions) {
            Button btn = new Button(this);
            btn.setText(a[0]);
            btn.setAllCaps(false);
            btn.setOnClickListener(v -> {
                if (a[1].equals("@report")) report(); else run(a[1].split(" "));
            });
            root.addView(btn);
        }
        Button imp = new Button(this);
        imp.setText("Import rootfs file (tar, tar.gz, tar.xz)");
        imp.setAllCaps(false);
        imp.setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, 77);
        });
        root.addView(imp);
        Button term = new Button(this);
        term.setText("Terminal (proot shell)");
        term.setAllCaps(false);
        term.setOnClickListener(v -> chooseRootfs());
        root.addView(term);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button share = new Button(this);
        share.setText("Share result");
        share.setAllCaps(false);
        share.setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType("text/plain");
            i.putExtra(Intent.EXTRA_SUBJECT, "ArmBox report");
            i.putExtra(Intent.EXTRA_TEXT, out.getText().toString());
            startActivity(Intent.createChooser(i, "Share ArmBox result"));
        });
        Button copy = new Button(this);
        copy.setText("Copy result");
        copy.setAllCaps(false);
        copy.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("ArmBox", out.getText().toString()));
        });
        row.addView(share, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(copy, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(row);
        out = new TextView(this);
        out.setTypeface(android.graphics.Typeface.MONOSPACE);
        out.setTextSize(11);
        out.setTextIsSelectable(true);
        out.setText(bin.isFile() ? "ready: " + bin : "MISSING: " + bin + "\nThe armbox binary was not packaged for this device ABI (see android/README.md).");
        ScrollView sv = new ScrollView(this);
        sv.addView(out);
        root.addView(sv, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);
    }

    private void run(String[] args) {
        out.setText("running: armbox " + String.join(" ", args) + " ...");
        new Thread(() -> {
            String text;
            try {
                ArmBoxClient.Result r = client.run(args);
                text = "exit " + r.exitCode + "\n" + r.stdout + (r.stderr.isEmpty() ? "" : "\n[stderr]\n" + r.stderr);
            } catch (Exception e) {
                text = "failed to run: " + e;
            }
            final String shown = text;
            runOnUiThread(() -> out.setText(shown));
        }).start();
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != 77 || res != RESULT_OK || data == null || data.getData() == null) return;
        final Uri uri = data.getData();
        String display = "rootfs";
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (i >= 0) display = c.getString(i);
            }
        } catch (Exception ignored) {
        }
        final String shown = display;
        out.setText("copying " + display + " into the app (large files take a while) ...");
        new Thread(() -> {
            File tmp = new File(getCacheDir(), shown.replaceAll("[^A-Za-z0-9._-]", "_"));
            String result;
            try {
                try (InputStream in = getContentResolver().openInputStream(uri); OutputStream o = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[1 << 16];
                    int n;
                    while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
                }
                // `boot` would also open a shell; `import` just stores it, named after the file
                String name = shown.replaceAll("(\\.(tar|tgz|gz|xz|zst|bz2|rootfs))+$", "").replaceAll("[^A-Za-z0-9_-]", "-");
                if (name.isEmpty()) name = "rootfs";
                ArmBoxClient.Result r = client.run(new String[] {"proot", "import", name, tmp.getAbsolutePath(), "--force"});
                result = "exit " + r.exitCode + "\n" + r.stdout + (r.stderr.isEmpty() ? "" : "\n[stderr]\n" + r.stderr);
            } catch (Exception e) {
                result = "import failed: " + e;
            } finally {
                tmp.delete();
            }
            final String text = result;
            runOnUiThread(() -> out.setText(text));
        }).start();
    }

    private void chooseRootfs() {
        new Thread(() -> {
            try {
                ArmBoxClient.Result r = client.run(new String[] {"proot", "list"});
                final java.util.List<String> names = new java.util.ArrayList<>();
                for (String line : r.stdout.split("\n")) {
                    if (!line.trim().isEmpty()) names.add(line.split("\t")[0]);
                }
                runOnUiThread(() -> {
                    if (names.isEmpty()) {
                        out.setText("No rootfs imported yet: use \"Import rootfs file\" first.");
                        return;
                    }
                    new AlertDialog.Builder(this).setTitle("Open which rootfs?").setItems(names.toArray(new String[0]), (d, which) -> {
                        Intent i = new Intent(this, TerminalActivity.class);
                        i.putExtra("rootfs", names.get(which));
                        startActivity(i);
                    }).show();
                });
            } catch (Exception e) {
                runOnUiThread(() -> out.setText("failed: " + e));
            }
        }).start();
    }

    private static String readFirstLine(String path) {
        try (BufferedReader r = new BufferedReader(new FileReader(path))) {
            String l = r.readLine();
            return l == null ? "(empty)" : l.trim();
        } catch (Exception e) {
            return "unreadable (" + e.getClass().getSimpleName() + ")";
        }
    }

    /** Facts about the phone that decide what ArmBox can do here. Read-only, no root. */
    private String diagnostics() {
        StringBuilder sb = new StringBuilder("== device ==\n");
        sb.append("model: ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL).append('\n');
        sb.append("android: ").append(Build.VERSION.RELEASE).append(" (sdk ").append(Build.VERSION.SDK_INT).append(")\n");
        sb.append("abis: ").append(String.join(",", Build.SUPPORTED_ABIS)).append('\n');
        sb.append("kernel: ").append(System.getProperty("os.version")).append('\n');
        File kvm = new File("/dev/kvm");
        sb.append("/dev/kvm: ").append(kvm.exists() ? "exists, readable=" + kvm.canRead() + " writable=" + kvm.canWrite() : "absent").append('\n');
        sb.append("selinux enforce: ").append(readFirstLine("/sys/fs/selinux/enforce")).append(" (1=enforcing; unreadable is normal for apps)\n");
        sb.append("native lib dir: ").append(getApplicationInfo().nativeLibraryDir).append('\n');
        sb.append("note: apps cannot use KVM on stock Android; this APK has no QEMU, so no guest can be started here.\n");
        return sb.toString();
    }

    private void report() {
        out.setText("building report (takes a few seconds) ...");
        new Thread(() -> {
            StringBuilder sb = new StringBuilder("ArmBox full report\n").append(diagnostics());
            String[][] steps = {{"version"}, {"hw"}, {"validate"}, {"compat"}, {"modes"}, {"bench", "integ", "--mb", "8"}};
            for (String[] st : steps) {
                sb.append("\n== armbox ").append(String.join(" ", st)).append(" ==\n");
                try {
                    ArmBoxClient.Result r = client.run(st);
                    sb.append("exit ").append(r.exitCode).append('\n').append(r.stdout);
                    if (!r.stderr.isEmpty()) sb.append("[stderr]\n").append(r.stderr);
                } catch (Exception e) {
                    sb.append("failed to run: ").append(e).append('\n');
                }
            }
            // proot self test for every imported rootfs: this is the result that matters on the phone
            try {
                ArmBoxClient.Result l = client.run(new String[] {"proot", "list"});
                for (String line : l.stdout.split("\n")) {
                    if (line.trim().isEmpty()) continue;
                    String nm = line.split("\t")[0];
                    sb.append("\n== armbox proot check ").append(nm).append(" ==\n");
                    ArmBoxClient.Result r = client.run(new String[] {"proot", "check", nm});
                    sb.append("exit ").append(r.exitCode).append('\n').append(r.stdout);
                    if (!r.stderr.isEmpty()) sb.append("[stderr]\n").append(r.stderr);
                }
            } catch (Exception e) {
                sb.append("\nproot check failed to run: ").append(e).append('\n');
            }
            final String shown = sb.toString();
            runOnUiThread(() -> out.setText(shown));
        }).start();
    }
}
