# Keep JNI native bridge signatures intact under R8
-keep class com.scdetector.app.ProbeBridge {
    public static native <methods>;
    public native <methods>;
    <init>();
}

# Keep AppZygote preload & isolated probe services under R8
-keep class com.scdetector.app.HbZygotePreload { *; }
-keep class com.scdetector.app.ProbeB2Service { *; }
-keep class com.scdetector.app.ProbeIsolatedService { *; }

# Suppress harmless warnings on dynamic framework reflection targets
-dontwarn android.os.SystemProperties
-dontwarn android.security.KeyStoreManager
-dontwarn android.security.keystore.KeyStoreManager
-dontwarn android.security.keystore2.**
