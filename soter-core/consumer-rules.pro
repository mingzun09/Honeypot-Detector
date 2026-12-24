# Keep Tencent SOTER AIDL interfaces, Parcelable models & dynamic reflection targets under R8
-keep class com.tencent.soter.soterserver.** { *; }
-keep class com.tencent.soter.core.model.** { *; }
-keep class com.tencent.soter.core.SoterCore { *; }
-keep class com.tencent.soter.core.sotercore.** { *; }
-dontwarn android.security.keystore.SoterKeyStoreProvider
-dontwarn android.hardware.fingerprint.**
-dontwarn com.tencent.soter.core.model.SoterExParameterProvider
