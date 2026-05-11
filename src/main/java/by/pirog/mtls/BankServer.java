package by.pirog.mtls;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManagerFactory;

public final class BankServer {
    private static final char[] SERVER_KEYSTORE_PASSWORD = "changeit".toCharArray();
    private static final char[] TRUSTSTORE_PASSWORD = "changeit".toCharArray();
    private static final String[] DESIRED_PROTOCOLS = {"TLSv1.3", "TLSv1.2"};
    private static final String[] DESIRED_CIPHERS = {
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    };

    private BankServer() {
    }

    public static void main(String[] args) throws Exception {
        SSLContext sslContext = buildServerSslContext();

        HttpsServer server = HttpsServer.create(new InetSocketAddress(8443), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(sslContext) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters sslParameters = getSSLContext().getDefaultSSLParameters();
                sslParameters.setNeedClientAuth(true);
                sslParameters.setProtocols(filterSupported(sslParameters.getProtocols(), DESIRED_PROTOCOLS));
                sslParameters.setCipherSuites(filterSupported(sslParameters.getCipherSuites(), DESIRED_CIPHERS));
                params.setSSLParameters(sslParameters);
            }
        });

        server.createContext("/api/payment", exchange -> {
            HttpsExchange httpsExchange = (HttpsExchange) exchange;
            var sslSession = httpsExchange.getSSLSession();
            logSessionDetails(sslSession);
            byte[] response = "mTLS success: bank accepted partner request".getBytes(StandardCharsets.UTF_8);
            httpsExchange.sendResponseHeaders(200, response.length);
            try (OutputStream os = httpsExchange.getResponseBody()) {
                os.write(response);
            }
        });

        server.setExecutor(null);
        server.start();
        System.out.println("BankServer started on https://localhost:8443/api/payment");
    }

    private static SSLContext buildServerSslContext() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(Path.of("certs/server/server.p12"))) {
            keyStore.load(in, SERVER_KEYSTORE_PASSWORD);
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, SERVER_KEYSTORE_PASSWORD);

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(Path.of("certs/trust/truststore-server.p12"))) {
            trustStore.load(in, TRUSTSTORE_PASSWORD);
        }

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return sslContext;
    }

    private static String[] filterSupported(String[] supported, String[] desired) {
        return Arrays.stream(desired)
                .filter(candidate -> Arrays.asList(supported).contains(candidate))
                .toArray(String[]::new);
    }

    private static void logSessionDetails(SSLSession session) {
        System.out.println("Negotiated protocol: " + session.getProtocol());
        System.out.println("Negotiated cipher suite: " + session.getCipherSuite());
        try {
            X509Certificate peer = (X509Certificate) session.getPeerCertificates()[0]; // Полученный сертификат [0] - сертификат клиента, [1] - сертификат CA
            X509Certificate local = (X509Certificate) session.getLocalCertificates()[0]; // Отправленный сертификат
            System.out.println("Peer(client) subject: " + peer.getSubjectX500Principal()); // Владалец сертификата
            System.out.println("Peer(client) issuer: " + peer.getIssuerX500Principal()); // Кто подписал сертификат
            System.out.println("Peer(client) serial: " + peer.getSerialNumber()); // Серийный номер
            System.out.println("Peer(client) valid until: " + peer.getNotAfter());
            System.out.println("Local(server) subject: " + local.getSubjectX500Principal());
            System.out.println("Local(server) issuer: " + local.getIssuerX500Principal());
        } catch (Exception e) {
            System.out.println("Certificate details unavailable: " + e.getMessage());
        }
    }
}
