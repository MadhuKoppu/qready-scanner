// Sample (intentionally vulnerable) ledger signer used to demo Q-Ready.
import java.security.*;
import javax.crypto.Cipher;

public class LedgerCrypto {
    public static KeyPair newKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public static byte[] sign(byte[] data, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    public static byte[] seal(byte[] data, Key aesKey) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, aesKey);
        return c.doFinal(data);
    }
}
