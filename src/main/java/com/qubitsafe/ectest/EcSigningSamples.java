package com.qubitsafe.ectest;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

public class EcSigningSamples {

    public byte[] signP256(byte[] data) {
        return signWithCurve("secp256r1", "SHA256withECDSA", data);
    }

    public byte[] signP384(byte[] data) {
        return signWithCurve("secp384r1", "SHA384withECDSA", data);
    }

    public byte[] signP521(byte[] data) {
        return signWithCurve("secp521r1", "SHA512withECDSA", data);
    }

    public byte[] signWithoutExplicitCurve(byte[] data) {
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

    private byte[] signWithCurve(String curveName, String sigAlg, byte[] data) {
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
