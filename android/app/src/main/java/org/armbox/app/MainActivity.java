package org.armbox.app;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.util.HashMap;
import java.util.Map;
import org.armbox.ArmBoxClient;

/**
 * Minimal front end: runs the bundled native `armbox` binary and shows its output. It contains no
 * virtualization logic. Android does not give apps access to /dev/kvm, so what this can show is native
 * information (`hw`, `validate`, `bench`) and what the binary can do without KVM (TCG emulation needs a QEMU
 * binary, which this APK does NOT bundle).
 *
 * UNTESTED: written without an Android SDK available; build it with ./gradlew assembleDebug and report errors.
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
        client = new ArmBoxClient(bin.getAbsolutePath(), env, 300);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (8 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);
        String[][] actions = {
            {"Version", "version"},
            {"Hardware (hw)", "hw"},
            {"Validate", "validate"},
            {"Compat", "compat"},
            {"List VMs", "list"},
            {"Bench integ (8 MiB)", "bench integ --mb 8"},
        };
        for (String[] a : actions) {
            Button btn = new Button(this);
            btn.setText(a[0]);
            btn.setAllCaps(false);
            btn.setOnClickListener(v -> run(a[1].split(" ")));
            root.addView(btn);
        }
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
}
