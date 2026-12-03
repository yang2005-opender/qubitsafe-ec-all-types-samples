package com.qubitsafe.ectest;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;

public class EcKeyExchangeSamples {

    public void ecdhP224KeyExchange() {
        runEcdhWithCurve("secp224r1");
    }

    public void ecdhP256KeyExchange() {
        runEcdhWithCurve("secp256r1");
    }

    public void ecdhP384KeyExchange() {
        runEcdhWithCurve("secp384r1");
    }

    public void ecdhP521KeyExchange() {
        runEcdhWithCurve("secp521r1");
    }

    public void explicitEcdhKeyPairGenerator() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ECDH");
            kpg.initialize(new ECGenParameterSpec("secp384r1"));
            KeyPair kp = kpg.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }

    public void ecdhWithoutCurveSpec() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            KeyPair kp = kpg.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }

    public void ecdhWithBitSize256() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256);
            KeyPair kp = kpg.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }

    private void runEcdhWithCurve(String curveName) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec(curveName));
            KeyPair kp = kpg.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }
}
