package ugarit.jdbc;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** TLS 1.3 with the channel binding of RFC 9266, which ties the login to this connection. */
final class Tls {
    static final String ALPN = "ugarit-dbms-v1";

    record Channel(Socket socket, InputStream in, OutputStream out, byte[] binding) {}

    // Java has had this since version 25. Before that, Bouncy Castle does the TLS.
    private static final Method EXPORT = export();

    private static Method export() {
        try {
            return ExtendedSSLSession.class.getMethod("exportKeyingMaterialData", String.class, byte[].class, int.class);
        } catch (NoSuchMethodException missing) {
            return null;
        }
    }

    static Channel open(Socket plain, String host, int port, String ca, String cert, String key) throws IOException, GeneralSecurityException {
        KeyStore trusted = KeyStore.getInstance(KeyStore.getDefaultType());
        trusted.load(null, null);
        int count = 0;
        for (Certificate item : certificates(ca)) trusted.setCertificateEntry("ca" + count++, item);
        if (count == 0) throw new GeneralSecurityException(ca + " holds no certificate");
        TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX");
        trust.init(trusted);
        if ((cert == null) != (key == null)) throw new GeneralSecurityException("The settings cert and key belong together");
        List<X509Certificate> chain = cert == null ? List.of() : certificates(cert);
        PrivateKey secret = key == null ? null : privateKey(key);
        if (EXPORT == null) {
            try {
                return BouncyCastle.open(plain, host, (X509TrustManager) trust.getTrustManagers()[0], chain, secret);
            } catch (NoClassDefFoundError missing) {
                throw new GeneralSecurityException("Java before version 25 needs bcprov, bctls and bcutil beside ugarit-jdbc.jar", missing);
            }
        }

        KeyManagerFactory keys = null;
        if (secret != null) {
            KeyStore own = KeyStore.getInstance(KeyStore.getDefaultType());
            own.load(null, null);
            own.setKeyEntry("client", secret, new char[0], chain.toArray(new Certificate[0]));
            keys = KeyManagerFactory.getInstance("PKIX");
            keys.init(own, new char[0]);
        }
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keys == null ? null : keys.getKeyManagers(), trust.getTrustManagers(), null);
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(plain, host, port, true);
        SSLParameters settings = socket.getSSLParameters();
        settings.setProtocols(new String[] {"TLSv1.3"});
        settings.setApplicationProtocols(new String[] {ALPN});
        settings.setEndpointIdentificationAlgorithm("HTTPS"); // Checks the name or address of the server.
        socket.setSSLParameters(settings);
        socket.startHandshake();
        if (!ALPN.equals(socket.getApplicationProtocol())) throw new IOException("This is not a UgaritDB server");
        try {
            byte[] binding = (byte[]) EXPORT.invoke(socket.getSession(), "EXPORTER-Channel-Binding", new byte[0], 32);
            return new Channel(socket, socket.getInputStream(), socket.getOutputStream(), binding);
        } catch (ReflectiveOperationException error) {
            throw new GeneralSecurityException("Java could not make the channel binding", error);
        }
    }

    private static List<X509Certificate> certificates(String file) throws IOException, GeneralSecurityException {
        List<X509Certificate> out = new ArrayList<>();
        for (Certificate item : CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(Files.readAllBytes(Path.of(file))))) {
            out.add((X509Certificate) item);
        }
        return out;
    }

    private static PrivateKey privateKey(String file) throws IOException, GeneralSecurityException {
        String text = Files.readString(Path.of(file), StandardCharsets.US_ASCII);
        int start = text.indexOf("-----BEGIN PRIVATE KEY-----");
        int end = text.indexOf("-----END PRIVATE KEY-----");
        if (start < 0 || end < start) throw new GeneralSecurityException(file + " holds no PKCS#8 key without a password");
        byte[] data = Base64.getMimeDecoder().decode(text.substring(start + 27, end));
        for (String algorithm : new String[] {"EC", "RSA", "Ed25519"}) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(data));
            } catch (InvalidKeySpecException wrongAlgorithm) {
                // Try the next one.
            }
        }
        throw new GeneralSecurityException(file + " holds a key of an unknown kind");
    }

    private Tls() {}
}
