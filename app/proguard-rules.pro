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

# Keep reflection targets used by KeyAttestationHoneyBadger & ZygiskArtHoneyBadger
-dontwarn android.os.SystemProperties
-dontwarn android.security.keystore2.**
-keepclassmembers class com.scdetector.app.KeyAttestationHoneyBadger { *; }
-keepclassmembers class com.scdetector.app.ZygiskArtHoneyBadger { *; }
-keepclassmembers class com.scdetector.app.HmaRemoteHoneyBadger { *; }
