package com.qubitsafe.ectest;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

public class EcCertificateSamples {

    public X509Certificate createP256Cert() {
        return buildSelfSignedEcCert("secp256r1", "CN=EC-P256-Test", "SHA256withECDSA");
    }

    public X509Certificate createP384Cert() {
        return buildSelfSignedEcCert("secp384r1", "CN=EC-P384-Test", "SHA384withECDSA");
    }

    public X509Certificate createP521Cert() {
        return buildSelfSignedEcCert("secp521r1", "CN=EC-P521-Test", "SHA512withECDSA");
    }

    public X509Certificate createUnsizedEcCert() {
        try {
            ensureBcProvider();
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            KeyPair kp = kpg.generateKeyPair();
            return signCertificate(kp, "CN=EC-NoSize-Test", "SHA256withECDSA");
        } catch (Throwable ignored) {
            return null;
        }
    }

    private X509Certificate buildSelfSignedEcCert(String curve, String subject, String sigAlg) {
        try {
            ensureBcProvider();
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec(curve));
            KeyPair kp = kpg.generateKeyPair();
            return signCertificate(kp, subject, sigAlg);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private X509Certificate signCertificate(KeyPair kp, String subject, String sigAlg) throws Exception {
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 60_000L);
        Date notAfter = new Date(now + 365L * 24 * 3600 * 1000);
        X500Name dn = new X500Name(subject);
        BigInteger serial = BigInteger.valueOf(now);

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                dn, serial, notBefore, notAfter, dn, kp.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder(sigAlg).build(kp.getPrivate());
        X509CertificateHolder holder = builder.build(signer);
        return new JcaX509CertificateConverter().getCertificate(holder);
    }

    private void ensureBcProvider() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }
}
