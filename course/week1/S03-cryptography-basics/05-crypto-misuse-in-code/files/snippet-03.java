// DocShare: encrypt files before they go to object storage (FileCrypto.java)
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.HexFormat;

public class FileCrypto {
    private final SecretKey key; // a 256-bit key from the KMS

    public FileCrypto(SecretKey key) { this.key = key; }

    public byte[] encrypt(byte[] file) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(file);
    }

    public byte[] decrypt(byte[] blob) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(blob);
    }

    public static void main(String[] args) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        FileCrypto fc = new FileCrypto(kg.generateKey());
        byte[] out = fc.encrypt("A".repeat(48).getBytes("UTF-8"));
        System.out.println(HexFormat.of().formatHex(out));
    }
}
