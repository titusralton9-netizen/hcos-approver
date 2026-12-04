package za.hcos.approver

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec

/**
 * HCOS Approver (phase 3B).
 *
 * One P-256 key lives in the phone's secure hardware under ALIAS. It can sign only after a
 * STRONG biometric (fingerprint) for EACH signature: setUserAuthenticationParameters(0, ...).
 * It never leaves the hardware. Enrolment exports the public key and Android's key-attestation
 * certificate chain so the gate can PROVE those properties instead of trusting this app.
 *
 * Launched by Termux:
 *   am start -n za.hcos.approver/.MainActivity --es mode approve --es request_b64 <base64>
 *   am start -n za.hcos.approver/.MainActivity --es mode enrol   --es challenge <64 hex>
 * Output goes to the clipboard with one line the Termux scripts recognise.
 */
class MainActivity : AppCompatActivity() {

    private companion object {
        const val ALIAS = "hcos-approver-hw"
        const val REQUEST_HEADER = "HCOS-APPROVAL-REQUEST v1"
        const val SIG_PREFIX = "HCOS-ANDROID-SIG v1"
        const val ENROL_HEADER = "HCOS-ANDROID-ENROL v1"
        const val MAX_REQUEST_BYTES = 16384
        val GREEN = Color.rgb(0x9d, 0xff, 0xa8)
        val BRIGHT = Color.rgb(0xd8, 0xff, 0xdc)
        val WARN = Color.rgb(0xff, 0xd3, 0x6b)
        val BAD = Color.rgb(0xff, 0x8a, 0x7a)
    }

    private lateinit var body: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val scroll = ScrollView(this).apply { setBackgroundColor(Color.BLACK) }
        body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(28), dp(18), dp(28))
        }
        scroll.addView(body)
        setContentView(scroll)
        route(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        route(intent)
    }

    // ------------------------------------------------------------------ routing

    private fun route(i: Intent) {
        body.removeAllViews()
        title("HCOS Approver")
        when (i.getStringExtra("mode")) {
            "approve" -> showApprove(i.getStringExtra("request_b64"))
            "enrol" -> showEnrol(i.getStringExtra("challenge"))
            else -> showHome()
        }
    }

    private fun showHome() {
        line(keyStatus(), GREEN)
        line("Approvals start from Termux with happrove. Enrolment starts from the gate's " +
            "enrolment script, which gives you a challenge to pass in.", GREEN)
        val box = EditText(this).apply {
            hint = "enrolment challenge (64 hex)"
            setTextColor(BRIGHT); setHintTextColor(Color.GRAY)
            typeface = Typeface.MONOSPACE
        }
        body.addView(box)
        button("Enrol with this challenge") { showEnrol(box.text.toString().trim()) }
    }

    // ------------------------------------------------------------------ enrolment

    private fun showEnrol(challengeHex: String?) {
        body.removeAllViews()
        title("Enrol this phone")
        val challenge = challengeHex?.takeIf { Regex("[0-9a-f]{64}").matches(it) }?.let { hexToBytes(it) }
        if (challenge == null) { line("Refused: the challenge must be 64 lowercase hex characters.", BAD); return }
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            line("Refused: this phone has no STRONG (class 3) biometric enrolled. Add a fingerprint in Android settings first.", BAD)
            return
        }
        if (keyStore().containsAlias(ALIAS)) {
            line("A hardware key already exists. Re-enrolment is deliberate: delete it first.", WARN)
            button("Delete the existing key") { confirmDelete() }
            return
        }
        line("This creates a P-256 key inside the phone's secure hardware. It will sign only after your fingerprint, every time, and can never be exported.", GREEN)
        button("Create hardware key") { enrol(challenge) }
    }

    private fun enrol(challenge: ByteArray) {
        val level = try {
            generate(challenge, strongBox = true); "STRONGBOX"
        } catch (e: StrongBoxUnavailableException) {
            // This phone has no StrongBox chip. The key goes to the TEE instead; the attestation
            // chain records which one it really is, and the gate's policy decides what it accepts.
            generate(challenge, strongBox = false); "TEE"
        }
        val ks = keyStore()
        val chain: Array<Certificate> = ks.getCertificateChain(ALIAS)
            ?: run { line("Error: no attestation chain returned.", BAD); return }
        val out = StringBuilder()
            .append(ENROL_HEADER).append('\n')
            .append("challenge: ").append(bytesToHex(challenge)).append('\n')
            .append("requested: ").append(level).append('\n')
            .append("reported: ").append(securityLevel()).append('\n')
            .append("android_sdk: ").append(Build.VERSION.SDK_INT).append('\n')
            .append("model: ").append(Build.MODEL).append('\n')
            .append("pubkey:\n").append(pem("PUBLIC KEY", chain[0].publicKey.encoded))
            .append("chain: ").append(chain.size).append('\n')
        chain.forEach { out.append(pem("CERTIFICATE", it.encoded)) }
        copy("HCOS enrolment", out.toString())
        body.removeAllViews()
        title("Enrolled")
        line("Key created in: ${securityLevel()}", BRIGHT)
        line("Public key SHA-256 (compare with the gate):", GREEN)
        line(sha256Hex(chain[0].publicKey.encoded), BRIGHT)
        line("The enrolment bundle (public key + attestation chain, no secrets) is on the clipboard. " +
            "Go back to Termux and paste it into the enrolment step.", GREEN)
    }

    private fun generate(challenge: ByteArray, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setAttestationChallenge(challenge)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(spec)
            generateKeyPair()
        }
    }

    private fun confirmDelete() {
        body.removeAllViews()
        title("Delete hardware key?")
        line("The gate will reject every approval from this phone until a new key is enrolled on the gate as root.", WARN)
        button("Yes, delete it") {
            keyStore().deleteEntry(ALIAS)
            route(Intent())
        }
    }

    // ------------------------------------------------------------------ approval

    private fun showApprove(requestB64: String?) {
        body.removeAllViews()
        title("Approval request")
        val req = try {
            Base64.decode(requestB64 ?: "", Base64.DEFAULT)
        } catch (e: IllegalArgumentException) {
            line("Refused: the request is not valid base64.", BAD); return
        }
        val text = req.toString(Charsets.UTF_8)
        if (req.isEmpty() || req.size > MAX_REQUEST_BYTES || !text.startsWith("$REQUEST_HEADER\n")) {
            line("Refused: this is not an HCOS approval request.", BAD); return
        }
        val nonce = Regex("^nonce: ([0-9a-f]{32})$", RegexOption.MULTILINE).find(text)?.groupValues?.get(1)
        val runName = Regex("^run: (\\S+)$", RegexOption.MULTILINE).find(text)?.groupValues?.get(1)
        if (nonce == null || runName == null) { line("Refused: the request has no valid run or nonce.", BAD); return }
        if (!keyStore().containsAlias(ALIAS)) { line("No hardware key on this phone yet. Enrol first.", BAD); return }

        val code = matchCode(req)
        line("MATCH CODE  ${code.substring(0, 3)} ${code.substring(3)}", BRIGHT, 26f)
        line("It must equal the code the gate shows.", GREEN)
        mono(text)
        button("Approve with fingerprint") { signWithFingerprint(req, runName, nonce, code) }
    }

    private fun signWithFingerprint(req: ByteArray, runName: String, nonce: String, code: String) {
        val sig = try {
            Signature.getInstance("SHA256withECDSA").apply {
                initSign(keyStore().getKey(ALIAS, null) as PrivateKey)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            line("This key was invalidated because the phone's fingerprints changed. Delete it and re-enrol.", BAD)
            return
        }
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val s = result.cryptoObject?.signature
                        ?: run { line("Error: no signature object returned.", BAD); return }
                    s.update(req)
                    val der = s.sign()
                    val out = "$SIG_PREFIX $nonce ${Base64.encodeToString(der, Base64.NO_WRAP)}"
                    copy("HCOS approval", out)
                    body.removeAllViews()
                    title("Signed")
                    line("$runName approved with your fingerprint (match $code).", BRIGHT)
                    line("The signature is on the clipboard. Go back to Termux and paste it at the prompt.", GREEN)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    line("Not signed: $errString", WARN)
                }
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Approve $runName")
            .setSubtitle("Match code ${code.substring(0, 3)} ${code.substring(3)}")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(sig))
    }

    // ------------------------------------------------------------------ helpers

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun keyStatus(): String {
        if (!keyStore().containsAlias(ALIAS)) return "No hardware key enrolled yet."
        return "Hardware key present (${securityLevel()}). Public key SHA-256: " +
            sha256Hex(keyStore().getCertificate(ALIAS).publicKey.encoded)
    }

    private fun securityLevel(): String {
        val key = keyStore().getKey(ALIAS, null) as? PrivateKey ?: return "none"
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            .getKeySpec(key, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                else -> "UNKNOWN(${info.securityLevel})"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "SECURE_HARDWARE" else "SOFTWARE"
        }
    }

    // Same rule as the gate and happrove: first 8 hex of SHA-256(request), as a number, mod 10^6.
    private fun matchCode(req: ByteArray): String {
        val h = sha256Hex(req)
        return "%06d".format(h.substring(0, 8).toLong(16) % 1_000_000)
    }

    private fun sha256Hex(b: ByteArray): String = bytesToHex(MessageDigest.getInstance("SHA-256").digest(b))

    private fun bytesToHex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun hexToBytes(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun pem(label: String, der: ByteArray): String =
        "-----BEGIN $label-----\n" + Base64.encodeToString(der, Base64.NO_WRAP).chunked(64).joinToString("\n") +
            "\n-----END $label-----\n"

    private fun copy(label: String, text: String) {
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
            .setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun title(t: String) = line(t, BRIGHT, 22f)

    private fun line(t: String, color: Int, size: Float = 16f) {
        body.addView(TextView(this).apply {
            text = t; setTextColor(color); textSize = size
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(6), 0, dp(6))
            setTextIsSelectable(true)
        })
    }

    private fun mono(t: String) {
        body.addView(TextView(this).apply {
            text = t; setTextColor(GREEN); textSize = 13f
            typeface = Typeface.MONOSPACE
            setBackgroundColor(Color.rgb(0x06, 0x12, 0x06))
            setPadding(dp(10), dp(10), dp(10), dp(10))
            setTextIsSelectable(true)
        })
    }

    private fun button(t: String, onClick: () -> Unit) {
        body.addView(Button(this).apply {
            text = t; isAllCaps = false
            setTextColor(Color.BLACK); setBackgroundColor(GREEN)
            gravity = Gravity.CENTER
            minHeight = dp(52)
            setOnClickListener { onClick() }
            (layoutParams as? LinearLayout.LayoutParams)?.topMargin = dp(12)
        })
        body.addView(View(this), LinearLayout.LayoutParams(1, dp(10)))
    }
}
