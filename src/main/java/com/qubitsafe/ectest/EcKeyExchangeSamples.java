package com.qubitsafe.ectest;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;

public class EcKeyExchangeSamples {

    public void ecdhP256KeyExchange() {
        try {
            KeyPair kp = generateEcKeyPairByCurve("secp256r1");
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }

    public void ecdhP384KeyExchange() {
        try {
            KeyPair kp = generateEcKeyPairByCurve("secp384r1");
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }

    public void ecdhP521KeyExchange() {
        try {
            KeyPair kp = generateEcKeyPairByCurve("secp521r1");
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }

    public void ecKeyAgreementWithoutCurveSpec() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            KeyPair kp = kpg.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
        } catch (Throwable ignored) {
        }
    }

    public void ecKeyAgreementByBitSizeFallback() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256);
            kpg.generateKeyPair();
            KeyAgreement.getInstance("ECDH");
        } catch (Throwable ignored) {
        }
    }

    private KeyPair generateEcKeyPairByCurve(String curveName) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec(curveName));
        return kpg.generateKeyPair();
    }
}
