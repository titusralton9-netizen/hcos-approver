package za.hcos.approver;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Base64;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.concurrent.Executor;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * HCOS Approver (phase 3B), built on the phone with Termux, no libraries.
 *
 * One P-256 key lives in the phone's secure hardware under ALIAS. It signs ONLY after a STRONG
 * biometric for EACH signature (setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)),
 * is invalidated if the phone's fingerprints change, and can never be exported. Enrolment
 * exports the public key and Android's key-attestation chain so the gate can PROVE those
 * properties instead of trusting this app.
 *
 *   am start -n za.hcos.approver/.MainActivity --es mode approve --es request_b64 BASE64
 *   am start -n za.hcos.approver/.MainActivity --es mode enrol   --es challenge 64HEX
 *
 * Output goes to the clipboard as one block the Termux scripts recognise.
 *
 * Deliberately no lambdas, anonymous classes or inner classes: Termux's d8 (R8 3.3) crashes on
 * the MethodParameters attribute that JDK 21 javac writes for inner-class constructors. Buttons
 * carry an action number and land in onClick below; the biometric callback is its own top-level
 * class, AuthCallback.
 */
public class MainActivity extends Activity implements View.OnClickListener, DialogInterface.OnClickListener {

    private static final String ALIAS = "hcos-approver-hw";
    private static final String REQUEST_HEADER = "HCOS-APPROVAL-REQUEST v1";
    private static final String SIG_PREFIX = "HCOS-ANDROID-SIG v1";
    private static final String ENROL_HEADER = "HCOS-ANDROID-ENROL v1";
    private static final int MAX_REQUEST_BYTES = 16384;
    private static final int GREEN = Color.rgb(0x9d, 0xff, 0xa8);
    private static final int BRIGHT = Color.rgb(0xd8, 0xff, 0xdc);
    private static final int WARN = Color.rgb(0xff, 0xd3, 0x6b);
    private static final int BAD = Color.rgb(0xff, 0x8a, 0x7a);

    private static final int ACT_ENROL_FROM_BOX = 1;
    private static final int ACT_ASK_DELETE = 2;
    private static final int ACT_CREATE_KEY = 3;
    private static final int ACT_YES_DELETE = 4;
    private static final int ACT_APPROVE = 5;

    private LinearLayout body;

    // State the buttons act on. Each screen sets what it needs before drawing its button.
    private EditText challengeBox;
    private byte[] pendingChallenge;
    private byte[] pendingRequest;
    private String pendingRun, pendingNonce, pendingCode;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.BLACK);
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(18), dp(28), dp(18), dp(28));
        scroll.addView(body);
        setContentView(scroll);
        route(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        route(intent);
    }

    // ------------------------------------------------------------------ routing

    private void route(Intent i) {
        body.removeAllViews();
        try {
            String mode = i.getStringExtra("mode");
            if ("approve".equals(mode)) showApprove(i.getStringExtra("request_b64"));
            else if ("enrol".equals(mode)) showEnrol(i.getStringExtra("challenge"));
            else showHome();
        } catch (Exception e) {
            line("Error: " + e, BAD, 15);
        }
    }

    private void showHome() throws Exception {
        title("HCOS Approver");
        line(keyStatus(), GREEN, 16);
        line("Approvals start from Termux with happrove. Enrolment starts from the gate's "
                + "enrolment step, which gives you a challenge.", GREEN, 16);
        challengeBox = new EditText(this);
        challengeBox.setHint("enrolment challenge (64 hex)");
        challengeBox.setTextColor(BRIGHT);
        challengeBox.setHintTextColor(Color.GRAY);
        challengeBox.setTypeface(Typeface.MONOSPACE);
        body.addView(challengeBox);
        button("Enrol with this challenge", ACT_ENROL_FROM_BOX);
    }

    // ------------------------------------------------------------------ enrolment

    private void showEnrol(String challengeHex) throws Exception {
        body.removeAllViews();
        title("Enrol this phone");
        if (challengeHex == null || !challengeHex.matches("[0-9a-f]{64}")) {
            line("Refused: the challenge must be 64 lowercase hex characters.", BAD, 16);
            return;
        }
        byte[] challenge = hexToBytes(challengeHex);
        BiometricManager bm = getSystemService(BiometricManager.class);
        if (bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                != BiometricManager.BIOMETRIC_SUCCESS) {
            line("Refused: no STRONG (class 3) biometric is set up on this phone. Add a fingerprint in Android settings first.", BAD, 16);
            return;
        }
        if (keyStore().containsAlias(ALIAS)) {
            line("A hardware key already exists. Re-enrolment is deliberate: delete it first.", WARN, 16);
            button("Delete the existing key", ACT_ASK_DELETE);
            return;
        }
        line("This creates a P-256 key inside the phone's secure hardware. It will sign only after "
                + "your fingerprint, every time, and can never be exported.", GREEN, 16);
        pendingChallenge = challenge;
        button("Create hardware key", ACT_CREATE_KEY);
    }

    private void enrol(byte[] challenge) throws Exception {
        String requested;
        try {
            generate(challenge, true);
            requested = "STRONGBOX";
        } catch (StrongBoxUnavailableException e) {
            // No StrongBox chip on this phone: the key goes to the TEE. The attestation chain
            // records which one it really is, and the gate's policy decides what it accepts.
            generate(challenge, false);
            requested = "TEE";
        }
        Certificate[] chain = keyStore().getCertificateChain(ALIAS);
        if (chain == null || chain.length == 0) {
            line("Error: no attestation chain was returned.", BAD, 16);
            return;
        }
        StringBuilder out = new StringBuilder();
        out.append(ENROL_HEADER).append('\n');
        out.append("challenge: ").append(bytesToHex(challenge)).append('\n');
        out.append("requested: ").append(requested).append('\n');
        out.append("reported: ").append(securityLevel()).append('\n');
        out.append("android_sdk: ").append(Build.VERSION.SDK_INT).append('\n');
        out.append("model: ").append(Build.MODEL).append('\n');
        out.append("pubkey:\n").append(pem("PUBLIC KEY", chain[0].getPublicKey().getEncoded()));
        out.append("chain: ").append(chain.length).append('\n');
        for (Certificate c : chain) out.append(pem("CERTIFICATE", c.getEncoded()));
        out.append("end\n");
        copy("HCOS enrolment", out.toString());

        body.removeAllViews();
        title("Enrolled");
        line("Key created in: " + securityLevel(), BRIGHT, 16);
        line("Public key SHA-256 (compare with the gate):", GREEN, 16);
        line(sha256Hex(chain[0].getPublicKey().getEncoded()), BRIGHT, 14);
        line("The enrolment block (public key + attestation chain, no secrets) is on the clipboard. "
                + "Go back to Termux and paste it into the enrolment step.", GREEN, 16);
    }

    private void generate(byte[] challenge, boolean strongBox) throws Exception {
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setAttestationChallenge(challenge)
                .setIsStrongBoxBacked(strongBox)
                .build();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        kpg.initialize(spec);
        kpg.generateKeyPair();
    }

    private void confirmDelete() {
        body.removeAllViews();
        title("Delete hardware key?");
        line("The gate will reject every approval from this phone until a new key is enrolled on the gate as root.", WARN, 16);
        button("Yes, delete it", ACT_YES_DELETE);
    }

    // ------------------------------------------------------------------ approval

    private void showApprove(String requestB64) throws Exception {
        body.removeAllViews();
        title("Approval request");
        byte[] req;
        try {
            req = Base64.decode(requestB64 == null ? "" : requestB64, Base64.DEFAULT);
        } catch (IllegalArgumentException e) {
            line("Refused: the request is not valid base64.", BAD, 16);
            return;
        }
        String text = new String(req, StandardCharsets.UTF_8);
        if (req.length == 0 || req.length > MAX_REQUEST_BYTES || !text.startsWith(REQUEST_HEADER + "\n")) {
            line("Refused: this is not an HCOS approval request.", BAD, 16);
            return;
        }
        String nonce = field(text, "^nonce: ([0-9a-f]{32})$");
        String runName = field(text, "^run: (\\S+)$");
        if (nonce == null || runName == null) {
            line("Refused: the request has no valid run or nonce.", BAD, 16);
            return;
        }
        if (!keyStore().containsAlias(ALIAS)) {
            line("No hardware key on this phone yet. Enrol first.", BAD, 16);
            return;
        }
        String code = matchCode(req);
        line("MATCH CODE  " + code.substring(0, 3) + " " + code.substring(3), BRIGHT, 26);
        line("It must equal the code the gate shows.", GREEN, 16);
        mono(text);
        pendingRequest = req;
        pendingRun = runName;
        pendingNonce = nonce;
        pendingCode = code;
        button("Approve with fingerprint", ACT_APPROVE);
    }

    private void signWithFingerprint() throws Exception {
        String runName = pendingRun, code = pendingCode;
        Signature sig = Signature.getInstance("SHA256withECDSA");
        try {
            sig.initSign((PrivateKey) keyStore().getKey(ALIAS, null));
        } catch (KeyPermanentlyInvalidatedException e) {
            line("This key was invalidated because the phone's fingerprints changed. Delete it and re-enrol.", BAD, 16);
            return;
        }
        Executor main = getMainExecutor();
        BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                .setTitle("Approve " + runName)
                .setSubtitle("Match code " + code.substring(0, 3) + " " + code.substring(3))
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Cancel", main, this)
                .build();
        prompt.authenticate(new BiometricPrompt.CryptoObject(sig), new CancellationSignal(), main,
                new AuthCallback(this));
    }

    /** Called by AuthCallback once the fingerprint unlocked the key for this one signature. */
    void onFingerprintOk(BiometricPrompt.AuthenticationResult result) {
        try {
            Signature s = result.getCryptoObject().getSignature();
            s.update(pendingRequest);
            byte[] der = s.sign();
            copy("HCOS approval", SIG_PREFIX + " " + pendingNonce + " "
                    + Base64.encodeToString(der, Base64.NO_WRAP));
            body.removeAllViews();
            title("Signed");
            line(pendingRun + " approved with your fingerprint (match " + pendingCode + ").", BRIGHT, 16);
            line("The signature is on the clipboard. Go back to Termux and paste it at the prompt.", GREEN, 16);
        } catch (Exception e) {
            line("Error while signing: " + e, BAD, 15);
        }
    }

    /** Called by AuthCallback when the prompt ends without a signature. */
    void onFingerprintError(CharSequence errString) {
        line("Not signed: " + errString, WARN, 16);
    }

    // ------------------------------------------------------------------ buttons

    /** Every button lands here, keyed by the action number stored in its tag. */
    @Override
    public void onClick(View v) {
        try {
            switch ((Integer) v.getTag()) {
                case ACT_ENROL_FROM_BOX:
                    showEnrol(challengeBox.getText().toString().trim());
                    break;
                case ACT_ASK_DELETE:
                    confirmDelete();
                    break;
                case ACT_CREATE_KEY:
                    enrol(pendingChallenge);
                    break;
                case ACT_YES_DELETE:
                    keyStore().deleteEntry(ALIAS);
                    route(new Intent());
                    break;
                case ACT_APPROVE:
                    signWithFingerprint();
                    break;
                default:
                    line("Error: unknown button", BAD, 15);
            }
        } catch (Exception e) {
            line("Error: " + e, BAD, 15);
        }
    }

    /** The biometric prompt's Cancel button. */
    @Override
    public void onClick(DialogInterface d, int which) {
        line("Cancelled. Nothing was signed.", WARN, 16);
    }

    // ------------------------------------------------------------------ helpers

    private KeyStore keyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    private String keyStatus() throws Exception {
        if (!keyStore().containsAlias(ALIAS)) return "No hardware key enrolled yet.";
        return "Hardware key present (" + securityLevel() + "). Public key SHA-256: "
                + sha256Hex(keyStore().getCertificate(ALIAS).getPublicKey().getEncoded());
    }

    @SuppressWarnings("deprecation")
    private String securityLevel() throws Exception {
        PrivateKey key = (PrivateKey) keyStore().getKey(ALIAS, null);
        if (key == null) return "none";
        KeyInfo info = KeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore")
                .getKeySpec(key, KeyInfo.class);
        if (Build.VERSION.SDK_INT >= 31) {
            switch (info.getSecurityLevel()) {
                case KeyProperties.SECURITY_LEVEL_STRONGBOX: return "STRONGBOX";
                case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "TEE";
                case KeyProperties.SECURITY_LEVEL_SOFTWARE: return "SOFTWARE";
                default: return "UNKNOWN(" + info.getSecurityLevel() + ")";
            }
        }
        return info.isInsideSecureHardware() ? "SECURE_HARDWARE" : "SOFTWARE";
    }

    private static String field(String text, String regex) {
        Matcher m = Pattern.compile(regex, Pattern.MULTILINE).matcher(text);
        return m.find() ? m.group(1) : null;
    }

    // Same rule as the gate and happrove: first 8 hex of SHA-256(request), as a number, mod 10^6.
    private static String matchCode(byte[] req) throws Exception {
        String h = sha256Hex(req);
        return String.format("%06d", Long.parseLong(h.substring(0, 8), 16) % 1_000_000L);
    }

    private static String sha256Hex(byte[] b) throws Exception {
        return bytesToHex(MessageDigest.getInstance("SHA-256").digest(b));
    }

    private static String bytesToHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    private static byte[] hexToBytes(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    private static String pem(String label, byte[] der) {
        String b64 = Base64.encodeToString(der, Base64.NO_WRAP);
        StringBuilder sb = new StringBuilder("-----BEGIN ").append(label).append("-----\n");
        for (int i = 0; i < b64.length(); i += 64) sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        return sb.append("-----END ").append(label).append("-----\n").toString();
    }

    private void copy(String label, String text) {
        ((ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE))
                .setPrimaryClip(ClipData.newPlainText(label, text));
    }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }

    private void title(String t) { line(t, BRIGHT, 22); }

    private void line(String t, int color, int size) {
        TextView v = new TextView(this);
        v.setText(t);
        v.setTextColor(color);
        v.setTextSize(size);
        v.setTypeface(Typeface.MONOSPACE);
        v.setPadding(0, dp(6), 0, dp(6));
        v.setTextIsSelectable(true);
        body.addView(v);
    }

    private void mono(String t) {
        TextView v = new TextView(this);
        v.setText(t);
        v.setTextColor(GREEN);
        v.setTextSize(13);
        v.setTypeface(Typeface.MONOSPACE);
        v.setBackgroundColor(Color.rgb(0x06, 0x12, 0x06));
        v.setPadding(dp(10), dp(10), dp(10), dp(10));
        v.setTextIsSelectable(true);
        body.addView(v);
    }

    private void button(String t, int action) {
        Button b = new Button(this);
        b.setText(t);
        b.setAllCaps(false);
        b.setTextColor(Color.BLACK);
        b.setBackgroundColor(GREEN);
        b.setMinHeight(dp(52));
        b.setTag(action);
        b.setOnClickListener(this);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(14);
        body.addView(b, lp);
    }
}
