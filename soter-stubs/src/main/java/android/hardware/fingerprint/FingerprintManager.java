package android.hardware.fingerprint;

import android.os.CancellationSignal;
import android.os.Handler;

import java.security.Signature;

import javax.crypto.Cipher;
import javax.crypto.Mac;

/**
 * Compile-only framework stub for compiling upstream Tencent/soter :soter-core against compileSdk 37
 * (where deprecated FingerprintManager was removed from android.jar). Never packaged into the APK.
 */
@SuppressWarnings("unused")
public class FingerprintManager {
    public static final int FINGERPRINT_ERROR_CANCELED = 5;
    public static final int FINGERPRINT_ERROR_LOCKOUT = 7;
    public static final int FINGERPRINT_ERROR_LOCKOUT_PERMANENT = 9;
    public static final int FINGERPRINT_ERROR_USER_CANCELED = 10;

    public boolean hasEnrolledFingerprints() {
        throw new UnsupportedOperationException("Stub!");
    }

    public boolean isHardwareDetected() {
        throw new UnsupportedOperationException("Stub!");
    }

    public void authenticate(
            CryptoObject crypto,
            CancellationSignal cancel,
            int flags,
            AuthenticationCallback callback,
            Handler handler) {
        throw new UnsupportedOperationException("Stub!");
    }

    public static final class CryptoObject {
        public CryptoObject(Signature signature) {
            throw new UnsupportedOperationException("Stub!");
        }

        public CryptoObject(Cipher cipher) {
            throw new UnsupportedOperationException("Stub!");
        }

        public CryptoObject(Mac mac) {
            throw new UnsupportedOperationException("Stub!");
        }

        public Signature getSignature() {
            throw new UnsupportedOperationException("Stub!");
        }

        public Cipher getCipher() {
            throw new UnsupportedOperationException("Stub!");
        }

        public Mac getMac() {
            throw new UnsupportedOperationException("Stub!");
        }
    }

    public static class AuthenticationResult {
        public CryptoObject getCryptoObject() {
            throw new UnsupportedOperationException("Stub!");
        }
    }

    public abstract static class AuthenticationCallback {
        public void onAuthenticationError(int errorCode, CharSequence errString) {}
        public void onAuthenticationHelp(int helpCode, CharSequence helpString) {}
        public void onAuthenticationSucceeded(AuthenticationResult result) {}
        public void onAuthenticationFailed() {}
    }
}
