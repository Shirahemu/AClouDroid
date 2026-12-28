# Keep JNI native entry points and Rust -> Kotlin SessionStore callback signatures intact under R8/ProGuard.
-keep class app.acloudroid.suite.jnibridge.JniNativeTransport {
    native <methods>;
}

-keep interface app.acloudroid.suite.jnibridge.SessionStoreNativeCallback {
    public int saveAtomicForAttempt(long, int, long, byte[], byte[], byte[]);
    public int saveActiveRefresh(long, int, byte[], byte[], byte[]);
    public int saveAtomic(int, long, byte[], byte[], byte[]);
    public byte[] load();
    public int markCleanupPending();
    public int completeCleanup();
    public int isCleanupPending();
}

-keep class * implements app.acloudroid.suite.jnibridge.SessionStoreNativeCallback {
    public int saveAtomicForAttempt(long, int, long, byte[], byte[], byte[]);
    public int saveActiveRefresh(long, int, byte[], byte[], byte[]);
    public int saveAtomic(int, long, byte[], byte[], byte[]);
    public byte[] load();
    public int markCleanupPending();
    public int completeCleanup();
    public int isCleanupPending();
}
