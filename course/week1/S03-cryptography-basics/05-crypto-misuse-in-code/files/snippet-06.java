// DocShare: download links that expire (ShareLinks.java)
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

public class ShareLinks {
    // a long random value, loaded from the vault into the environment
    private static final String SECRET = System.getenv("LINK_SECRET");

    static String sign(String fileId, long expires) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        String data = SECRET + fileId + expires;
        byte[] digest = md.digest(data.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    static boolean verify(String fileId, long expires, String sig)
            throws Exception {
        if (expires < System.currentTimeMillis() / 1000) return false;
        return sign(fileId, expires).equals(sig);
    }

    public static void main(String[] args) throws Exception {
        if (SECRET == null) throw new IllegalStateException("LINK_SECRET not set");
        long exp = System.currentTimeMillis() / 1000 + 3600;
        String sig = sign("doc-1042", exp);
        System.out.println("/download/doc-1042?expires=" + exp + "&sig=" + sig);
        System.out.println("valid: " + verify("doc-1042", exp, sig));
    }
}
