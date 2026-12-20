package io.labscope;

import android.app.Activity;
import android.content.pm.PackageInfo;
import android.content.res.AssetManager;
import android.os.Bundle;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

/** LabScope Mobile — WebView console over the on-device Node.js engine. */
public class MainActivity extends Activity {
    private static final String UI_URL = "http://127.0.0.1:8790/";

    private WebView webView;
    private int retries = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        webView = new WebView(this);
        setContentView(webView);

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setUseWideViewPort(true);
        ws.setLoadWithOverviewMode(true);
        ws.setSupportZoom(true);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedError(WebView v, WebResourceRequest req, WebResourceError err) {
                if (req != null && req.isForMainFrame() && retries < 40) {
                    retries++;
                    v.postDelayed(() -> v.loadUrl(UI_URL), 500);
                }
            }
        });

        // Engine thread: extract the app bundle (first run / version change),
        // then run the real Node.js engine with LabScope's CLI.
        new Thread(() -> {
            try {
                extractBundle();
            } catch (Exception ignored) {
            }
            Engine.startNode(
                    getFilesDir().getAbsolutePath(),
                    new String[] {"node", getFilesDir() + "/app/dist/labscan.js", "--ui=8790"});
        }, "labscan-engine").start();

        webView.postDelayed(() -> webView.loadUrl(UI_URL), 1200);
    }

    /** Copy assets/app -> filesDir/app when the installed version changed. */
    private void extractBundle() throws Exception {
        String rev = "?";
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            rev = pi.versionName + "#1";
        } catch (Exception ignored) {
        }

        File root = new File(getFilesDir(), "app");
        File marker = new File(getFilesDir(), "app.rev");
        if (marker.exists() && root.isDirectory() && rev.equals(readAll(marker))) {
            return;
        }

        deleteRecursively(root);
        copyAssetDir(getAssets(), "app", root);

        try (FileOutputStream out = new FileOutputStream(marker)) {
            out.write(rev.getBytes("UTF-8"));
        }
    }

    private static void copyAssetDir(AssetManager am, String path, File dst) throws Exception {
        String[] children = am.list(path);
        if (children == null || children.length == 0) {
            // It is a file.
            dst.getParentFile().mkdirs();
            try (InputStream in = am.open(path);
                    OutputStream out = new FileOutputStream(dst)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            return;
        }
        dst.mkdirs();
        for (String child : children) {
            copyAssetDir(am, path + "/" + child, new File(dst, child));
        }
    }

    private static void deleteRecursively(File f) {
        if (f == null || !f.exists()) return;
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) {
                deleteRecursively(k);
            }
        }
        f.delete();
    }

    private static String readAll(File f) throws Exception {
        try (InputStream in = new java.io.FileInputStream(f)) {
            byte[] buf = new byte[256];
            int n = in.read(buf);
            return n <= 0 ? "" : new String(buf, 0, n, "UTF-8");
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }
}
