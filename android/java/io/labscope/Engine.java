package io.labscope;

/** Loads the embedded Node.js engine (nodejs-mobile) and starts it on a thread. */
public final class Engine {
    static {
        System.loadLibrary("node");
        System.loadLibrary("native");
    }

    private Engine() {}

    /** Runs node::Start(workDir, args) on the calling thread. Blocks until the engine exits. */
    public static native int startNode(String workDir, String[] args);
}
