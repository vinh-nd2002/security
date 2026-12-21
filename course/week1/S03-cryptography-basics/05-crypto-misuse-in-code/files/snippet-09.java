// DocShare: sign the nightly audit-log export (ExportSigner.java)
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;

public class ExportSigner {
    // run once; the key pair is kept for the 7 years the exports are archived
    public static KeyPair newSigningKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }

    public static String sign(byte[] export, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(key);
        s.update(export);
        return Base64.getEncoder().encodeToString(s.sign());
    }

    public static void main(String[] args) throws Exception {
        KeyPair kp = newSigningKey();
        byte[] export = "2026-12-18,login,u1042,ok\n"
                .getBytes(StandardCharsets.UTF_8);
        String sig = sign(export, kp.getPrivate());
        System.out.println("signature: " + sig);
    }
}
