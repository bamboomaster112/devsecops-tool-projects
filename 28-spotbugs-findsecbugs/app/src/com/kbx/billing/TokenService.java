package com.kbx.billing;

import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Reset tokens, password hashes and encrypted card references. */
public class TokenService {
    private static final byte[] KEY = "k3y-2024".getBytes();

    public String resetToken() {
        return Long.toHexString(new Random().nextLong());
    }

    public String hashPassword(String password) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(password.getBytes()));
    }

    public byte[] encryptCardRef(String ref) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "DES"));
        return cipher.doFinal(ref.getBytes());
    }
}
