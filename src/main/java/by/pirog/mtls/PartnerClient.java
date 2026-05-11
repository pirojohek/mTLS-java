package by.pirog.mtls;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManagerFactory;

public final class PartnerClient {
    private static final char[] CLIENT_KEYSTORE_PASSWORD = "changeit".toCharArray();
    private static final char[] TRUSTSTORE_PASSWORD = "changeit".toCharArray();
    private static final String[] DESIRED_PROTOCOLS = {"TLSv1.3", "TLSv1.2"};
    private static final String[] DESIRED_CIPHERS = {
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    };

    private PartnerClient() {
    }

    public static void main(String[] args) throws Exception {
        SSLContext sslContext = buildClientSslContext();
        SSLParameters sslParameters = sslContext.getDefaultSSLParameters();
        sslParameters.setProtocols(filterSupported(sslParameters.getProtocols(), DESIRED_PROTOCOLS));
        sslParameters.setCipherSuites(filterSupported(sslParameters.getCipherSuites(), DESIRED_CIPHERS));

        HttpClient client = HttpClient.newBuilder()
                .sslContext(sslContext)
                .sslParameters(sslParameters)
                .build();

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("https://localhost:8443/api/payment"))
                .GET()
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        response.sslSession().ifPresent(PartnerClient::logSessionDetails);
        System.out.println("HTTP status: " + response.statusCode());
        System.out.println("Body: " + response.body());
    }

    private static SSLContext buildClientSslContext() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(Path.of("certs/client/client.p12"))) {
            keyStore.load(in, CLIENT_KEYSTORE_PASSWORD);
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, CLIENT_KEYSTORE_PASSWORD);

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(Path.of("certs/trust/truststore-client.p12"))) {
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
            X509Certificate peer = (X509Certificate) session.getPeerCertificates()[0];
            X509Certificate local = (X509Certificate) session.getLocalCertificates()[0];
            System.out.println("Peer(server) subject: " + peer.getSubjectX500Principal());
            System.out.println("Peer(server) issuer: " + peer.getIssuerX500Principal());
            System.out.println("Peer(server) serial: " + peer.getSerialNumber());
            System.out.println("Peer(server) valid until: " + peer.getNotAfter());
            System.out.println("Local(client) subject: " + local.getSubjectX500Principal());
            System.out.println("Local(client) issuer: " + local.getIssuerX500Principal());
        } catch (Exception e) {
            System.out.println("Certificate details unavailable: " + e.getMessage());
        }
    }
}
