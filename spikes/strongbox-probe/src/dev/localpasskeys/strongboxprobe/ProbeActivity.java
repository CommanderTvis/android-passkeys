package dev.localpasskeys.strongboxprobe;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.util.ArrayList;
import java.util.List;

/**
 * Generates ML-DSA-65 and ML-DSA-87 keys with setIsStrongBoxBacked(true) and checks, three ways, that they live in
 * StrongBox: KeyInfo's security level, the KeyMint security level in the attestation certificate, and a successful
 * signature. Green only if both parameter sets pass all three. Every line is also logged under the tag StrongBoxProbe.
 */
public final class ProbeActivity extends Activity {
    static final String TAG = "StrongBoxProbe";
    static final String KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17";

    private final StringBuilder report = new StringBuilder();
    private TextView text;
    private ScrollView scroll;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        text = new TextView(this);
        text.setTextColor(Color.WHITE);
        text.setTextSize(14f);
        text.setPadding(40, 120, 40, 40);
        text.setText("Probing StrongBox...");
        scroll = new ScrollView(this);
        scroll.addView(text);
        scroll.setBackgroundColor(Color.DKGRAY);
        setContentView(scroll);
        new Thread(new Runnable() { public void run() { runProbe(); } }).start();
    }

    private void line(String s) {
        Log.i(TAG, s);
        report.append(s).append('\n');
    }

    private void runProbe() {
        line("device: " + Build.MANUFACTURER + " " + Build.MODEL + ", SDK " + Build.VERSION.SDK_INT);
        line("feature strongbox_keystore: "
                + getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE));
        line("");
        Result control = probeEc();
        line("");
        Result ml65 = probeMlDsa(KeyProperties.KEY_ALGORITHM_ML_DSA_65);
        line("");
        Result ml87 = probeMlDsa(KeyProperties.KEY_ALGORITHM_ML_DSA_87);
        line("");
        boolean green = ml65.ok && ml87.ok;
        line("control EC P-256 in StrongBox: " + (control.ok ? "PASS" : "FAIL"));
        line("ML-DSA-65 in StrongBox: " + (ml65.ok ? "PASS" : "FAIL"));
        line("ML-DSA-87 in StrongBox: " + (ml87.ok ? "PASS" : "FAIL"));
        line("");
        line("== diagnostics (not gating) ==");
        diag(KeyProperties.KEY_ALGORITHM_ML_DSA_65, true, false);
        diag(KeyProperties.KEY_ALGORITHM_ML_DSA_65, false, true);
        diag(KeyProperties.KEY_ALGORITHM_ML_DSA_65, false, false);
        diag(KeyProperties.KEY_ALGORITHM_ML_DSA_87, false, true);
        line("VERDICT: " + (green ? "GREEN" : "RED"));
        final int color = green ? Color.rgb(0x1b, 0x8a, 0x3a) : Color.rgb(0xb3, 0x1b, 0x1b);
        final String body = (green ? "GREEN: ML-DSA lives in StrongBox\n\n" : "RED: ML-DSA not in StrongBox\n\n") + report;
        runOnUiThread(new Runnable() {
            public void run() {
                scroll.setBackgroundColor(color);
                text.setText(body);
            }
        });
    }

    private void diag(String paramSet, boolean strongBox, boolean attest) {
        String alias = "diag-" + paramSet.toLowerCase() + (strongBox ? "-sb" : "-tee") + (attest ? "-att" : "");
        String label = paramSet + (strongBox ? " StrongBox" : " TEE") + (attest ? " with attestation" : " no attestation");
        try {
            deleteAlias(alias);
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(paramSet, "AndroidKeyStore");
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setIsStrongBoxBacked(strongBox);
            if (attest) b.setAttestationChallenge("diag".getBytes());
            kpg.initialize(b.build());
            KeyPair kp = kpg.generateKeyPair();
            KeyFactory kf = KeyFactory.getInstance(kp.getPrivate().getAlgorithm(), "AndroidKeyStore");
            int level = kf.getKeySpec(kp.getPrivate(), KeyInfo.class).getSecurityLevel();
            Signature s = Signature.getInstance(paramSet);
            s.initSign(kp.getPrivate());
            s.update("diag".getBytes());
            int len = s.sign().length;
            String att = "";
            if (attest) {
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                int[] lv = attestationLevels((X509Certificate) ks.getCertificateChain(alias)[0]);
                att = ", attestation keyMint=" + levelName(lv[1]);
            }
            line(label + ": OK, KeyInfo=" + levelName(level) + att + ", signature " + len + " B");
        } catch (Throwable t) {
            String d = describe(t);
            int cut = d.indexOf("Caused by");
            line(label + ": FAIL " + (cut > 0 ? d.substring(0, cut).trim() : d) + (d.contains("TRANSACTION_FAILED") ? " [TRANSACTION_FAILED]" : ""));
        }
    }

    static final class Result {
        boolean ok;
    }

    private Result probeEc() {
        Result r = new Result();
        String alias = "probe-ec-p256";
        line("== control: EC P-256, StrongBox ==");
        try {
            deleteAlias(alias);
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            kpg.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setIsStrongBoxBacked(true)
                    .setAttestationChallenge("control".getBytes())
                    .build());
            KeyPair kp = kpg.generateKeyPair();
            r.ok = checkKey(alias, kp, KeyProperties.KEY_ALGORITHM_EC, new String[] {"SHA256withECDSA"});
        } catch (Throwable t) {
            line("FAIL " + describe(t));
        }
        return r;
    }

    private interface SpecVariant {
        String name();

        KeyPairGenerator generator() throws Exception;

        KeyGenParameterSpec.Builder adjust(KeyGenParameterSpec.Builder b);
    }

    private Result probeMlDsa(final String paramSet) {
        Result r = new Result();
        String alias = "probe-" + paramSet.toLowerCase();
        line("== " + paramSet + ", StrongBox ==");
        List<SpecVariant> variants = new ArrayList<>();
        variants.add(new SpecVariant() {
            public String name() { return "getInstance(\"" + paramSet + "\")"; }
            public KeyPairGenerator generator() throws Exception {
                return KeyPairGenerator.getInstance(paramSet, "AndroidKeyStore");
            }
            public KeyGenParameterSpec.Builder adjust(KeyGenParameterSpec.Builder b) { return b; }
        });
        variants.add(new SpecVariant() {
            public String name() { return "getInstance(\"ML-DSA\") + NamedParameterSpec(\"" + paramSet + "\")"; }
            public KeyPairGenerator generator() throws Exception {
                return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA, "AndroidKeyStore");
            }
            public KeyGenParameterSpec.Builder adjust(KeyGenParameterSpec.Builder b) {
                return b.setAlgorithmParameterSpec(new NamedParameterSpec(paramSet));
            }
        });
        variants.add(new SpecVariant() {
            public String name() { return "getInstance(\"" + paramSet + "\") + DIGEST_NONE"; }
            public KeyPairGenerator generator() throws Exception {
                return KeyPairGenerator.getInstance(paramSet, "AndroidKeyStore");
            }
            public KeyGenParameterSpec.Builder adjust(KeyGenParameterSpec.Builder b) {
                return b.setDigests(KeyProperties.DIGEST_NONE);
            }
        });

        for (SpecVariant v : variants) {
            try {
                deleteAlias(alias);
                KeyPairGenerator kpg = v.generator();
                KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setIsStrongBoxBacked(true)
                        .setAttestationChallenge(("challenge-" + paramSet).getBytes());
                kpg.initialize(v.adjust(b).build());
                KeyPair kp = kpg.generateKeyPair();
                line("generated via " + v.name());
                r.ok = checkKey(alias, kp, paramSet, new String[] {paramSet, KeyProperties.KEY_ALGORITHM_ML_DSA});
                return r;
            } catch (Throwable t) {
                line("variant " + v.name() + ": " + describe(t));
            }
        }
        line("FAIL: no variant generated a StrongBox " + paramSet + " key");
        return r;
    }

    private boolean checkKey(String alias, KeyPair kp, String keyFactoryAlg, String[] sigAlgs) throws Exception {
        boolean ok = true;
        PrivateKey priv = kp.getPrivate();

        try {
            KeyFactory kf = KeyFactory.getInstance(priv.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = kf.getKeySpec(priv, KeyInfo.class);
            int level = info.getSecurityLevel();
            line("KeyInfo security level: " + levelName(level));
            if (level != KeyProperties.SECURITY_LEVEL_STRONGBOX) ok = false;
        } catch (Throwable t) {
            line("KeyInfo: " + describe(t));
            ok = false;
        }

        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            Certificate[] chain = ks.getCertificateChain(alias);
            line("attestation chain length: " + (chain == null ? 0 : chain.length));
            int[] levels = attestationLevels((X509Certificate) chain[0]);
            line("attestation: attestationSecurityLevel=" + levelName(levels[0])
                    + ", keyMintSecurityLevel=" + levelName(levels[1]));
            if (levels[0] != 2 || levels[1] != 2) ok = false;
            line("leaf public key: " + chain[0].getPublicKey().getAlgorithm() + ", "
                    + chain[0].getPublicKey().getEncoded().length + " B SPKI");
        } catch (Throwable t) {
            line("attestation: " + describe(t));
            ok = false;
        }

        byte[] msg = "local-passkeys strongbox probe".getBytes();
        boolean signed = false;
        for (String alg : sigAlgs) {
            try {
                Signature s = Signature.getInstance(alg);
                s.initSign(priv);
                s.update(msg);
                byte[] sig = s.sign();
                line("signed with Signature(\"" + alg + "\"): " + sig.length + " B");
                signed = true;
                try {
                    Signature v = Signature.getInstance(alg);
                    v.initVerify(kp.getPublic());
                    v.update(msg);
                    line("on-device verify: " + v.verify(sig));
                } catch (Throwable t) {
                    line("on-device verify unavailable (not gating): " + describe(t));
                }
                break;
            } catch (Throwable t) {
                line("Signature(\"" + alg + "\"): " + describe(t));
            }
        }
        if (!signed) ok = false;
        return ok;
    }

    /** Returns {attestationSecurityLevel, keyMintSecurityLevel} from the KeyDescription extension. */
    static int[] attestationLevels(X509Certificate leaf) throws Exception {
        byte[] ext = leaf.getExtensionValue(KEY_DESCRIPTION_OID);
        if (ext == null) throw new IllegalStateException("no KeyDescription extension");
        Der outer = new Der(ext, 0);           // OCTET STRING wrapping the extension value
        Der seq = new Der(ext, outer.valueStart); // KeyDescription SEQUENCE
        int p = seq.valueStart;
        Der attVersion = new Der(ext, p); p = attVersion.end;
        Der attLevel = new Der(ext, p); p = attLevel.end;
        Der kmVersion = new Der(ext, p); p = kmVersion.end;
        Der kmLevel = new Der(ext, p);
        return new int[] {attLevel.intValue(ext), kmLevel.intValue(ext)};
    }

    static final class Der {
        final int tag, valueStart, length, end;

        Der(byte[] b, int off) {
            tag = b[off] & 0xff;
            int len = b[off + 1] & 0xff;
            int p = off + 2;
            if ((len & 0x80) != 0) {
                int n = len & 0x7f;
                len = 0;
                for (int i = 0; i < n; i++) len = (len << 8) | (b[p++] & 0xff);
            }
            valueStart = p;
            length = len;
            end = p + len;
        }

        int intValue(byte[] b) {
            int v = 0;
            for (int i = valueStart; i < end; i++) v = (v << 8) | (b[i] & 0xff);
            return v;
        }
    }

    static String levelName(int level) {
        switch (level) {
            case 0: return "SOFTWARE(0)";
            case 1: return "TEE(1)";
            case 2: return "STRONGBOX(2)";
            case -1: return "UNKNOWN_SECURE(-1)";
            default: return "UNKNOWN(" + level + ")";
        }
    }

    static String describe(Throwable t) {
        StringBuilder sb = new StringBuilder(t.getClass().getSimpleName() + ": " + t.getMessage());
        Throwable c = t.getCause();
        while (c != null) {
            sb.append(" <- ").append(c.getClass().getSimpleName()).append(": ").append(c.getMessage());
            c = c.getCause();
        }
        return sb.toString();
    }

    private static void deleteAlias(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(alias)) ks.deleteEntry(alias);
    }
}
