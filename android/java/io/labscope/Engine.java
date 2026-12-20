package io.labscope;

/** Loads the embedded Node.js engine (nodejs-mobile) and starts it on a thread. */
public final class Engine {
    private static boolean loaded = false;

    private Engine() {}

    /** Loads the native libraries. Safe to call more than once; throws on failure. */
    public static synchronized void ensureLoaded() {
        if (loaded) {
            return;
        }
        System.loadLibrary("c++_shared");
        System.loadLibrary("node");
        System.loadLibrary("native");
        loaded = true;
    }

    /** Runs node::Start(workDir, args) on the calling thread. Blocks until the engine exits. */
    public static native int startNode(String workDir, String[] args);
}
