import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Secure Java cryptography sample — corrected versions for false-positive testing.
 */
public class Secure {

    // CWE-321 remediated: key loaded from environment variable
    private static final byte[] KEY = Base64.getDecoder().decode(
        System.getenv("CRYPTO_KEY")
    );

    // CWE-327 remediated: SHA-256
    public static String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(password.getBytes("UTF-8"));
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    // CWE-327/ECB remediated: AES-GCM (authenticated, no ECB)
    public static byte[] encryptGcm(byte[] data) throws Exception {
        SecureRandom sr = new SecureRandom();
        byte[] iv = new byte[12];
        sr.nextBytes(iv);
        SecretKeySpec keySpec = new SecretKeySpec(KEY, "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec params = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, params);
        byte[] ct = cipher.doFinal(data);
        byte[] result = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, result, 0, iv.length);
        System.arraycopy(ct, 0, result, iv.length, ct.length);
        return result;
    }

    // CWE-329 remediated: fresh random IV per encryption
    public static byte[] encryptCbc(byte[] data) throws Exception {
        SecureRandom sr = new SecureRandom();
        byte[] iv = new byte[16];
        sr.nextBytes(iv);
        SecretKeySpec keySpec = new SecretKeySpec(KEY, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        byte[] ct = cipher.doFinal(data);
        byte[] result = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, result, 0, iv.length);
        System.arraycopy(ct, 0, result, iv.length, ct.length);
        return result;
    }

    // CWE-338 remediated: SecureRandom
    public static byte[] generateKey() {
        SecureRandom sr = new SecureRandom();
        byte[] key = new byte[32];  // 256 bits
        sr.nextBytes(key);
        return key;
    }

    // CWE-326 remediated: AES-256 (256-bit key)
    public static SecretKey makeAes256Key() throws Exception {
        javax.crypto.KeyGenerator kg = javax.crypto.KeyGenerator.getInstance("AES");
        kg.init(256, new SecureRandom());
        return kg.generateKey();
    }
}
