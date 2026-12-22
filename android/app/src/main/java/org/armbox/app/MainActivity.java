package org.armbox.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.widget.ImageView;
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
 * Front end for the bundled native `armbox` binary: runs its commands and shows the output. It contains no
 * virtualization logic. Android does not give apps access to /dev/kvm, so what works here is native information
 * (`hw`, `validate`, `bench`) and proot userlands; there is no QEMU in this APK.
 * Built by CI; the dark card layout is new in 0.7.4 and has not been seen on a device by the developer.
 */
public class MainActivity extends Activity {
    private static final int BG = 0xFF0B1220, CARD = 0xFF141C2F, STROKE = 0xFF26324D, TXT = 0xFFE8ECF6, SUB = 0xFF8B96B0;
    private static final int GREEN = 0xFF3DDC84, AMBER = 0xFFFFB454, RED = 0xFFFF6B6B;

    private TextView out;
    private TextView statusDot;
    private TextView statusLabel;
    private ScrollView page;
    private View outCard;
    private ArmBoxClient client;

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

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

        String ver = "";
        try {
            ver = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {
        }

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(16), dp(12), dp(16), dp(24));

        // header
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_launcher);
        header.addView(logo, new LinearLayout.LayoutParams(dp(44), dp(44)));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(dp(12), 0, 0, 0);
        titles.addView(text("ArmBox", 22, TXT, true));
        titles.addView(text("v" + ver + " (" + Build.SUPPORTED_ABIS[0] + ")", 12, SUB, false));
        header.addView(titles, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        ImageView termBtn = new ImageView(this);
        termBtn.setImageResource(R.drawable.ic_terminal);
        termBtn.setPadding(dp(10), dp(10), dp(10), dp(10));
        termBtn.setOnClickListener(v -> chooseRootfs());
        header.addView(termBtn, new LinearLayout.LayoutParams(dp(44), dp(44)));
        col.addView(header);

        // main action
        col.addView(banner(), lp(0, 16, 0, 0));

        col.addView(section("SYSTEM & HARDWARE"));
        col.addView(row(card(R.drawable.ic_chip, "Hardware (hw)", "CPU, architecture, SoC", null, () -> run("hw")),
                card(R.drawable.ic_info, "Version", "App & binary info", null, () -> run("version"))));
        col.addView(row(card(R.drawable.ic_shield, "Validate", "Environment check", null, () -> run("validate")),
                card(R.drawable.ic_gauge, "Compatibility", "Kernel & features", null, () -> run("compat"))));

        col.addView(section("VIRTUALIZATION & ENVIRONMENTS"));
        col.addView(card(R.drawable.ic_modes, "Modes", "Which of native / proot / qemu / pi can work here", "native / proot / qemu / pi", () -> run("modes")), lp(0, 0, 0, 10));
        col.addView(card(R.drawable.ic_info, "Network test", "DNS + internet from the app (used by proot guests)", null, () -> run("net")), lp(0, 0, 0, 10));
        col.addView(card(R.drawable.ic_server, "List VMs", "VMs stored by ArmBox", null, () -> run("list")), lp(0, 0, 0, 10));
        col.addView(row(card(R.drawable.ic_upload, "Import rootfs", "tar, tar.gz, tar.xz", null, () -> pickRootfs()),
                card(R.drawable.ic_bolt, "Bench integ", "Host-side, 8 MiB", null, () -> run("bench", "integ", "--mb", "8"))));

        col.addView(section("INTERACTIVE TERMINAL"));
        col.addView(card(R.drawable.ic_terminal, "Terminal (proot shell)", "Interactive shell in an imported rootfs", "PROOT", () -> chooseRootfs()));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams half = new LinearLayout.LayoutParams(0, dp(48), 1f);
        half.setMargins(0, 0, dp(6), 0);
        actions.addView(pill(R.drawable.ic_share, "Share result", () -> {
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType("text/plain");
            i.putExtra(Intent.EXTRA_SUBJECT, "ArmBox report");
            i.putExtra(Intent.EXTRA_TEXT, out.getText().toString());
            startActivity(Intent.createChooser(i, "Share ArmBox result"));
        }), half);
        LinearLayout.LayoutParams half2 = new LinearLayout.LayoutParams(0, dp(48), 1f);
        half2.setMargins(dp(6), 0, 0, 0);
        actions.addView(pill(R.drawable.ic_copy, "Copy result", () -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("ArmBox", out.getText().toString()));
        }), half2);
        col.addView(actions, lp(0, 16, 0, 0));

        // output card
        LinearLayout oc = new LinearLayout(this);
        oc.setOrientation(LinearLayout.VERTICAL);
        oc.setBackground(rounded(CARD, STROKE, 14));
        oc.setPadding(dp(14), dp(12), dp(14), dp(14));
        LinearLayout st = new LinearLayout(this);
        st.setOrientation(LinearLayout.HORIZONTAL);
        st.setGravity(Gravity.CENTER_VERTICAL);
        statusDot = text("\u25CF", 12, GREEN, true);
        statusLabel = text("READY", 12, GREEN, true);
        statusLabel.setPadding(dp(6), 0, 0, 0);
        st.addView(statusDot);
        st.addView(statusLabel);
        oc.addView(st);
        out = new TextView(this);
        out.setTypeface(Typeface.MONOSPACE);
        out.setTextSize(11);
        out.setTextColor(TXT);
        out.setTextIsSelectable(true);
        out.setPadding(0, dp(8), 0, 0);
        out.setMinHeight(dp(120));
        oc.addView(out);
        outCard = oc;
        col.addView(oc, lp(0, 12, 0, 0));
        show(bin.isFile() ? "ready: " + bin : "MISSING: " + bin + "\nThe armbox binary was not packaged for this device ABI (see android/README.md).");

        page = new ScrollView(this);
        page.setBackgroundColor(BG);
        page.setFillViewport(true);
        page.addView(col);
        setContentView(page);
    }

    // ------------------------------------------------------------------ small UI helpers
    private LinearLayout.LayoutParams lp(int l, int t, int r, int bt) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.setMargins(dp(l), dp(t), dp(r), dp(bt));
        return p;
    }

    private TextView text(String s, int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private GradientDrawable rounded(int fill, int stroke, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radiusDp));
        if (stroke != 0) g.setStroke(dp(1), stroke);
        return g;
    }

    private View section(String label) {
        TextView t = text(label, 12, SUB, true);
        t.setLetterSpacing(0.08f);
        t.setPadding(0, dp(22), 0, dp(10));
        return t;
    }

    private View banner() {
        LinearLayout b = new LinearLayout(this);
        b.setOrientation(LinearLayout.HORIZONTAL);
        b.setGravity(Gravity.CENTER_VERTICAL);
        GradientDrawable g = new GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT, new int[] {0xFF4F6BFF, 0xFF8B3DFF});
        g.setCornerRadius(dp(18));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), g, null));
        b.setPadding(dp(18), dp(18), dp(18), dp(18));
        LinearLayout t = new LinearLayout(this);
        t.setOrientation(LinearLayout.VERTICAL);
        t.addView(text("Run full diagnostic report", 19, 0xFFFFFFFF, true));
        TextView sub = text("Device, hardware, modes, proot self test", 13, 0xFFE3E6FF, false);
        sub.setPadding(0, dp(4), 0, dp(10));
        t.addView(sub);
        TextView badge = text("RECOMMENDED", 10, 0xFFFFFFFF, true);
        badge.setPadding(dp(10), dp(4), dp(10), dp(4));
        badge.setBackground(rounded(0x33FFFFFF, 0, 8));
        t.addView(badge, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        b.addView(t, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        ImageView play = new ImageView(this);
        play.setImageResource(R.drawable.ic_play);
        play.setPadding(dp(14), dp(14), dp(14), dp(14));
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(0x44FFFFFF);
        play.setBackground(circle);
        b.addView(play, new LinearLayout.LayoutParams(dp(52), dp(52)));
        b.setOnClickListener(v -> report());
        return b;
    }

    private LinearLayout card(int icon, String title, String sub, String badge, Runnable click) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.HORIZONTAL);
        c.setGravity(Gravity.CENTER_VERTICAL);
        c.setBackground(new RippleDrawable(ColorStateList.valueOf(0x228AA4FF), rounded(CARD, STROKE, 14), null));
        c.setPadding(dp(14), dp(14), dp(14), dp(14));
        ImageView iv = new ImageView(this);
        iv.setImageResource(icon);
        c.addView(iv, new LinearLayout.LayoutParams(dp(28), dp(28)));
        LinearLayout tx = new LinearLayout(this);
        tx.setOrientation(LinearLayout.VERTICAL);
        tx.setPadding(dp(12), 0, 0, 0);
        LinearLayout line = new LinearLayout(this);
        line.setOrientation(LinearLayout.HORIZONTAL);
        line.setGravity(Gravity.CENTER_VERTICAL);
        line.addView(text(title, 15, TXT, true));
        if (badge != null) {
            TextView bd = text(badge, 10, 0xFFB8C4E8, false);
            bd.setPadding(dp(8), dp(2), dp(8), dp(2));
            bd.setBackground(rounded(0xFF1F2A44, 0, 8));
            LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            bp.setMargins(dp(8), 0, 0, 0);
            line.addView(bd, bp);
        }
        tx.addView(line);
        tx.addView(text(sub, 12, SUB, false));
        c.addView(tx, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        c.setOnClickListener(v -> click.run());
        return c;
    }

    private View row(View a, View b) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams pa = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        pa.setMargins(0, 0, dp(5), 0);
        LinearLayout.LayoutParams pb = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        pb.setMargins(dp(5), 0, 0, 0);
        r.addView(a, pa);
        r.addView(b, pb);
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rp.setMargins(0, 0, 0, dp(10));
        r.setLayoutParams(rp);
        return r;
    }

    private View pill(int icon, String label, Runnable click) {
        LinearLayout p = new LinearLayout(this);
        p.setOrientation(LinearLayout.HORIZONTAL);
        p.setGravity(Gravity.CENTER);
        p.setBackground(new RippleDrawable(ColorStateList.valueOf(0x228AA4FF), rounded(0, 0xFF3A4766, 24), null));
        ImageView iv = new ImageView(this);
        iv.setImageResource(icon);
        p.addView(iv, new LinearLayout.LayoutParams(dp(20), dp(20)));
        TextView t = text(label, 14, TXT, true);
        t.setPadding(dp(8), 0, 0, 0);
        p.addView(t);
        p.setOnClickListener(v -> click.run());
        return p;
    }

    /** Shows `s` in the output card; the status label follows what the text says. */
    private void show(String s) {
        out.setText(s);
        String low = s.toLowerCase();
        boolean busy = low.startsWith("running") || low.startsWith("building") || low.startsWith("copying");
        boolean bad = low.contains("failed") || low.contains("[fail]") || low.contains("missing") || low.contains("error:");
        int color = busy ? AMBER : bad ? RED : GREEN;
        statusDot.setTextColor(color);
        statusLabel.setTextColor(color);
        statusLabel.setText(busy ? "RUNNING" : bad ? "CHECK OUTPUT" : low.startsWith("ready") ? "READY" : "DONE");
        if (page != null && outCard != null) page.post(() -> page.smoothScrollTo(0, outCard.getTop()));
    }

    private void run(String... args) {
        show("running: armbox " + String.join(" ", args) + " ...");
        new Thread(() -> {
            String text;
            try {
                ArmBoxClient.Result r = client.run(args);
                text = "exit " + r.exitCode + "\n" + r.stdout + (r.stderr.isEmpty() ? "" : "\n[stderr]\n" + r.stderr);
            } catch (Exception e) {
                text = "failed to run: " + e;
            }
            final String shown = text;
            runOnUiThread(() -> show(shown));
        }).start();
    }

    private void pickRootfs() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, 77);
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
        show("copying " + display + " into the app (large files take a while) ...");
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
            runOnUiThread(() -> show(text));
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
                        show("No rootfs imported yet: use \"Import rootfs file\" first.");
                        return;
                    }
                    new AlertDialog.Builder(this).setTitle("Open which rootfs?").setItems(names.toArray(new String[0]), (d, which) -> {
                        Intent i = new Intent(this, TerminalActivity.class);
                        i.putExtra("rootfs", names.get(which));
                        startActivity(i);
                    }).show();
                });
            } catch (Exception e) {
                runOnUiThread(() -> show("failed: " + e));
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
        show("building report (takes a few seconds) ...");
        new Thread(() -> {
            StringBuilder sb = new StringBuilder("ArmBox full report\n").append(diagnostics());
            String[][] steps = {{"version"}, {"hw"}, {"validate"}, {"compat"}, {"modes"}, {"net"}, {"bench", "integ", "--mb", "8"}};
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
            runOnUiThread(() -> show(shown));
        }).start();
    }
}
