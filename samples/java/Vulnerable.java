import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Random;

/**
 * Vulnerable Java cryptography sample — demonstrates all 6 misuse categories.
 * DO NOT USE IN PRODUCTION. For static analysis testing only.
 */
public class Vulnerable {

    // CWE-321: Hardcoded cryptographic key
    private static final String SECRET_KEY = "hardcoded_secret";  // VULN: baked into source

    // CWE-327: Weak hash algorithm — MD5
    public static String hashPasswordMd5(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");  // VULN: MD5 is broken
        byte[] hash = md.digest(password.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    // CWE-327: Weak hash algorithm — SHA-1
    public static String hashPasswordSha1(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");  // VULN: SHA-1 collisions known
        byte[] hash = md.digest(password.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    // CWE-327: ECB mode
    public static byte[] encryptEcb(byte[] data) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");  // VULN: ECB leaks patterns
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return cipher.doFinal(data);
    }

    // CWE-329: Static IV reuse
    private static final byte[] STATIC_IV = new byte[16];  // VULN: all-zero fixed IV

    public static byte[] encryptCbc(byte[] data) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.getBytes(), "AES");
        javax.crypto.spec.IvParameterSpec ivSpec =
            new javax.crypto.spec.IvParameterSpec(STATIC_IV);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        return cipher.doFinal(data);
    }

    // CWE-338: Insecure PRNG
    public static byte[] generateKey() {
        Random rng = new Random();  // VULN: java.util.Random is not cryptographically secure
        byte[] key = new byte[16];
        rng.nextBytes(key);
        return key;
    }

    // CWE-326: Insufficient key length — DES uses 56-bit effective key
    public static byte[] encryptDes(byte[] data) throws Exception {
        byte[] keyBytes = "weakkey!".getBytes();  // VULN: 8-byte / 64-bit DES key
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "DES");
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return cipher.doFinal(data);
    }
}
