package ugarit.jdbc;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Hashtable;
import java.util.List;
import java.util.Locale;
import java.util.Vector;
import javax.net.ssl.X509TrustManager;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateEntry;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.ProtocolName;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;

/**
 * TLS for Java before version 25. Bouncy Castle gives the channel binding only
 * at the end of the handshake, and only to this interface of it.
 */
final class BouncyCastle {
    static Tls.Channel open(Socket plain, String host, X509TrustManager trust, List<X509Certificate> chain, PrivateKey key)
        throws IOException {
        Client client = new Client(host, trust, chain, key);
        TlsClientProtocol protocol = new TlsClientProtocol(plain.getInputStream(), plain.getOutputStream());
        protocol.connect(client);
        return new Tls.Channel(plain, protocol.getInputStream(), protocol.getOutputStream(), client.binding);
    }

    /** True if the certificate names the host, which is a name or an address without a lookup. */
    static boolean names(X509Certificate certificate, String host) throws GeneralSecurityException, IOException {
        // Only an address has a colon, or ends in a number.
        boolean address = host.indexOf(':') >= 0 || host.matches("[0-9.]+");
        for (List<?> entry : certificate.getSubjectAlternativeNames() == null ? List.<List<?>>of() : certificate.getSubjectAlternativeNames()) {
            int kind = (Integer) entry.get(0);
            if (address && kind == 7 && InetAddress.getByName(host).equals(InetAddress.getByName((String) entry.get(1)))) return true;
            if (address || kind != 2) continue;
            String wanted = host.toLowerCase(Locale.ROOT);
            String name = ((String) entry.get(1)).toLowerCase(Locale.ROOT);
            if (name.equals(wanted)) return true;
            // *.example.org stands for one label.
            int dot = wanted.indexOf('.');
            if (name.startsWith("*.") && name.indexOf('.', 2) > 0 && dot > 0 && name.substring(1).equals(wanted.substring(dot))) return true;
        }
        return false;
    }

    private static final class Client extends DefaultTlsClient implements TlsAuthentication {
        private static final String LABEL = "EXPORTER-Channel-Binding";
        private final String host;
        private final X509TrustManager trust;
        private final List<X509Certificate> chain;
        private final PrivateKey key;
        private byte[] binding;

        Client(String host, X509TrustManager trust, List<X509Certificate> chain, PrivateKey key) {
            super(new BcTlsCrypto(new SecureRandom()));
            this.host = host;
            this.trust = trust;
            this.chain = chain;
            this.key = key;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.TLSv13.only();
        }

        @Override
        protected Vector<ProtocolName> getProtocolNames() {
            return new Vector<>(List.of(ProtocolName.asUtf8Encoding(Tls.ALPN)));
        }

        @Override
        public TlsAuthentication getAuthentication() {
            return this;
        }

        @Override
        public void notifyServerCertificate(TlsServerCertificate server) throws IOException {
            try {
                TlsCertificate[] sent = server.getCertificate().getCertificateList();
                if (sent.length == 0) throw new TlsFatalAlert(AlertDescription.bad_certificate);
                X509Certificate[] certificates = new X509Certificate[sent.length];
                CertificateFactory factory = CertificateFactory.getInstance("X.509");
                for (int i = 0; i < sent.length; i++) {
                    certificates[i] = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(sent[i].getEncoded()));
                }
                trust.checkServerTrusted(certificates, "UNKNOWN");
                if (!names(certificates[0], host)) {
                    throw new TlsFatalAlert(AlertDescription.bad_certificate, "The certificate of the server is not for " + host);
                }
            } catch (GeneralSecurityException error) {
                throw new TlsFatalAlert(AlertDescription.bad_certificate, "The certificate of the server is not trusted: " + error.getMessage(), error);
            }
        }

        @Override
        public TlsCredentials getClientCredentials(CertificateRequest request) throws IOException {
            if (key == null) return null;
            AsymmetricKeyParameter secret = PrivateKeyFactory.createKey(key.getEncoded());
            int scheme;
            if (secret instanceof RSAKeyParameters) {
                scheme = SignatureScheme.rsa_pss_rsae_sha256;
            } else if (secret instanceof Ed25519PrivateKeyParameters) {
                scheme = SignatureScheme.ed25519;
            } else {
                scheme = switch (((ECPrivateKeyParameters) secret).getParameters().getCurve().getFieldSize()) {
                    case 256 -> SignatureScheme.ecdsa_secp256r1_sha256;
                    case 384 -> SignatureScheme.ecdsa_secp384r1_sha384;
                    case 521 -> SignatureScheme.ecdsa_secp521r1_sha512;
                    default -> throw new TlsFatalAlert(AlertDescription.internal_error, "The curve of the client key is not supported");
                };
            }
            SignatureAndHashAlgorithm algorithm = SignatureScheme.getSignatureAndHashAlgorithm(scheme);
            if (!request.getSupportedSignatureAlgorithms().contains(algorithm)) return null;
            BcTlsCrypto crypto = (BcTlsCrypto) getCrypto();
            CertificateEntry[] entries = new CertificateEntry[chain.size()];
            for (int i = 0; i < entries.length; i++) {
                try {
                    entries[i] = new CertificateEntry(crypto.createCertificate(chain.get(i).getEncoded()), new Hashtable<>());
                } catch (GeneralSecurityException error) {
                    throw new IOException(error);
                }
            }
            return new BcDefaultTlsCredentialedSigner(new TlsCryptoParameters(context), crypto, secret,
                new Certificate(request.getCertificateRequestContext(), entries), algorithm);
        }

        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            ProtocolName protocol = context.getSecurityParametersConnection().getApplicationProtocol();
            if (protocol == null || !protocol.getUtf8Decoding().equals(Tls.ALPN)) throw new IOException("This is not a UgaritDB server");
            binding = context.exportKeyingMaterial(LABEL, new byte[0], 32);
        }
    }

    private BouncyCastle() {}
}
