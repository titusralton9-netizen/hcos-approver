package za.hcos.approver;

import android.hardware.biometrics.BiometricPrompt;

/**
 * Biometric result handler for MainActivity. A separate top-level class on purpose: Termux's
 * d8 (R8 3.3) crashes on the MethodParameters attribute JDK 21 javac writes for anonymous and
 * inner-class constructors. This constructor takes one ordinary parameter, so no such attribute.
 */
class AuthCallback extends BiometricPrompt.AuthenticationCallback {

    private final MainActivity activity;

    AuthCallback(MainActivity activity) {
        this.activity = activity;
    }

    @Override
    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
        activity.onFingerprintOk(result);
    }

    @Override
    public void onAuthenticationError(int errorCode, CharSequence errString) {
        activity.onFingerprintError(errString);
    }
}
