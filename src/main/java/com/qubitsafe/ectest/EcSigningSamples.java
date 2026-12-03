package com.qubitsafe.ectest;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

public class EcSigningSamples {

    public byte[] signEcdsaP224(byte[] data) {
        return signWithEc("secp224r1", "SHA224withECDSA", data);
    }

    public byte[] signEcdsaP256(byte[] data) {
        return signWithEc("secp256r1", "SHA256withECDSA", data);
    }

    public byte[] signEcdsaP384(byte[] data) {
        return signWithEc("secp384r1", "SHA384withECDSA", data);
    }

    public byte[] signEcdsaP521(byte[] data) {
        return signWithEc("secp521r1", "SHA512withECDSA", data);
    }

    public byte[] signExplicitEcdsaKeyGen(byte[] data) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ECDSA");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(kp.getPrivate());
            sig.update(data);
            return sig.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    public byte[] signEcWithoutExplicitCurve(byte[] data) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            KeyPair kp = kpg.generateKeyPair();
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(kp.getPrivate());
            sig.update(data);
            return sig.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    private byte[] signWithEc(String curveName, String sigAlg, byte[] data) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec(curveName));
            KeyPair kp = kpg.generateKeyPair();
            Signature sig = Signature.getInstance(sigAlg);
            sig.initSign(kp.getPrivate());
            sig.update(data);
            return sig.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }
}
