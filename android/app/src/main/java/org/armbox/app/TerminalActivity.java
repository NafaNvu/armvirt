package org.armbox.app;

import android.app.Activity;
import android.os.Bundle;
import android.text.method.ScrollingMovementMethod;
import android.view.KeyEvent;
import android.view.inputmethod.EditorInfo;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * A small terminal for `armbox proot shell NAME`: the shell runs on a pseudo-terminal created by the armbox binary,
 * so prompts, line editing and Ctrl-C behave like a real shell. This is NOT a full terminal emulator: escape
 * sequences are stripped, there is no cursor addressing (full-screen programs such as vi/top will not render).
 */
public class TerminalActivity extends Activity {
    private static final Pattern CSI = Pattern.compile("\u001B\\[[0-9;?]*[ -/]*[@-~]");
    private static final Pattern OSC = Pattern.compile("\u001B\\][^\u0007\u001B]*(\u0007|\u001B\\\\)");
    private static final int MAX_CHARS = 200_000;

    private TextView screen;
    private ScrollView scroll;
    private EditText input;
    private Process proc;
    private OutputStream procIn;
    private final StringBuilder text = new StringBuilder();

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String name = getIntent().getStringExtra("rootfs");
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFF0B1220);
        float d = getResources().getDisplayMetrics().density;
        TextView title = new TextView(this);
        title.setText("proot  \u2022  " + name);
        title.setTextColor(0xFFE8ECF6);
        title.setTextSize(16);
        title.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        title.setGravity(Gravity.CENTER_VERTICAL);
        title.setPadding((int) (16 * d), (int) (14 * d), (int) (16 * d), (int) (10 * d));
        root.addView(title);

        screen = new TextView(this);
        screen.setTypeface(android.graphics.Typeface.MONOSPACE);
        screen.setTextSize(12);
        screen.setTextIsSelectable(true);
        screen.setBackgroundColor(0xFF0F1626);
        screen.setPadding(24, 16, 24, 16);
        screen.setTextColor(0xFFE0E0E0);
        scroll = new ScrollView(this);
        scroll.addView(screen);
        root.addView(scroll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout keys = new LinearLayout(this);
        keys.setOrientation(LinearLayout.HORIZONTAL);
        String[][] k = {{"Ctrl-C", "\u0003"}, {"Ctrl-D", "\u0004"}, {"Tab", "\t"}, {"Esc", "\u001B"}, {"Up", "\u001B[A"}, {"Down", "\u001B[B"}};
        for (String[] key : k) {
            Button btn = new Button(this);
            btn.setText(key[0]);
            btn.setAllCaps(false);
            btn.setTextColor(0xFFE8ECF6);
            btn.setTextSize(12);
            btn.setMinWidth(0);
            btn.setMinimumWidth(0);
            GradientDrawable kb = new GradientDrawable();
            kb.setColor(0xFF141C2F);
            kb.setStroke((int) d, 0xFF26324D);
            kb.setCornerRadius(10 * d);
            btn.setBackground(kb);
            btn.setOnClickListener(v -> send(key[1]));
            keys.addView(btn, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        }
        root.addView(keys);

        input = new EditText(this);
        input.setSingleLine(true);
        input.setTypeface(android.graphics.Typeface.MONOSPACE);
        input.setHint("command, then Enter");
        input.setTextColor(0xFFE8ECF6);
        input.setHintTextColor(0xFF6B7794);
        input.setImeOptions(EditorInfo.IME_ACTION_SEND);
        input.setOnEditorActionListener((v, actionId, ev) -> {
            if (actionId == EditorInfo.IME_ACTION_SEND || (ev != null && ev.getKeyCode() == KeyEvent.KEYCODE_ENTER)) {
                sendLine();
                return true;
            }
            return false;
        });
        root.addView(input);
        setContentView(root);

        start(name);
    }

    private void start(String name) {
        File bin = new File(getApplicationInfo().nativeLibraryDir, "libarmbox.so");
        File home = new File(getFilesDir(), "armbox");
        home.mkdirs();
        try {
            ProcessBuilder pb = new ProcessBuilder(bin.getAbsolutePath(), "proot", "shell", name, "--size", "80x24");
            pb.environment().put("ARMBOX_HOME", home.getAbsolutePath());
            pb.environment().put("HOME", getFilesDir().getAbsolutePath());
            pb.environment().put("TMPDIR", getCacheDir().getAbsolutePath());
            pb.redirectErrorStream(true);
            proc = pb.start();
            procIn = proc.getOutputStream();
        } catch (Exception e) {
            append("failed to start: " + e + "\n");
            return;
        }
        final InputStream out = proc.getInputStream();
        new Thread(() -> {
            byte[] buf = new byte[4096];
            try {
                int n;
                while ((n = out.read(buf)) > 0) {
                    final String s = new String(buf, 0, n, StandardCharsets.UTF_8);
                    runOnUiThread(() -> append(s));
                }
            } catch (Exception ignored) {
            }
            int code = -1;
            try {
                code = proc.waitFor();
            } catch (InterruptedException ignored) {
            }
            final int c = code;
            runOnUiThread(() -> append("\n[shell exited with code " + c + "]\n"));
        }).start();
    }

    private void sendLine() {
        String s = input.getText().toString();
        input.setText("");
        send(s + "\n");
    }

    private void send(String s) {
        if (procIn == null) return;
        new Thread(() -> {
            try {
                procIn.write(s.getBytes(StandardCharsets.UTF_8));
                procIn.flush();
            } catch (Exception ignored) {
            }
        }).start();
    }

    /** Applies the few control characters a line-oriented shell needs; strips the rest of the escape sequences. */
    private void append(String raw) {
        String s = OSC.matcher(raw).replaceAll("");
        s = CSI.matcher(s).replaceAll("");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\b' || c == 0x7f) {
                if (text.length() > 0 && text.charAt(text.length() - 1) != '\n') text.deleteCharAt(text.length() - 1);
            } else if (c == '\r') {
                // a lone CR returns to the line start: drop the current line (shells redraw it)
                if (i + 1 < s.length() && s.charAt(i + 1) == '\n') continue;
                int nl = text.lastIndexOf("\n");
                text.setLength(nl + 1);
            } else if (c == '\n' || c == '\t' || c >= 0x20) {
                text.append(c);
            }
        }
        if (text.length() > MAX_CHARS) text.delete(0, text.length() - MAX_CHARS / 2);
        screen.setText(text);
        scroll.post(() -> scroll.fullScroll(ScrollView.FOCUS_DOWN));
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (proc != null) proc.destroy();
    }
}
