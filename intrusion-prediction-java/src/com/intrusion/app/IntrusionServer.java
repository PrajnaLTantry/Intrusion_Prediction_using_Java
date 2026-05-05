package com.intrusion.app;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.DecimalFormat;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

public class IntrusionServer {
    private final HttpServer server;
    private final Path staticDir;
    private final IntrusionModel model;
    private final DecimalFormat percentFormat = new DecimalFormat("0.00");
    private final List<Map<String, String>> threatEntries = new CopyOnWriteArrayList<>();

    public IntrusionServer(int port, Path staticDir, IntrusionModel model) throws IOException {
        this.staticDir = staticDir;
        this.model = model;
        seedThreatEntries();
        this.server = HttpServer.create(new InetSocketAddress(port), 0);
        this.server.createContext("/", new StaticFileHandler());
        this.server.createContext("/api/predict", new PredictHandler());
        this.server.createContext("/api/model-info", new ModelInfoHandler());
        this.server.createContext("/api/threats", new ThreatHandler());
        this.server.setExecutor(null);
    }

    public void start() {
        server.start();
    }

    private class StaticFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/")) {
                path = "/index.html";
            }

            Path requested = staticDir.resolve(path.substring(1)).normalize();
            if (!requested.startsWith(staticDir) || !Files.exists(requested) || Files.isDirectory(requested)) {
                sendResponse(exchange, 404, "text/plain; charset=UTF-8", "File not found.");
                return;
            }

            String contentType = guessContentType(requested);
            byte[] content = Files.readAllBytes(requested);
            sendResponse(exchange, 200, contentType, content);
        }
    }

    private class PredictHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "text/plain; charset=UTF-8", "Method not allowed.");
                return;
            }

            String body = readRequestBody(exchange.getRequestBody());
            Map<String, String> form = parseForm(body);

            try {
                String[] featureNames = model.getFeatureNames();
                double[] features = new double[featureNames.length];
                for (int i = 0; i < featureNames.length; i++) {
                    features[i] = Double.parseDouble(form.get(featureNames[i]));
                }

                PredictionResult result = model.predict(features);
                String json = "{"
                        + "\"label\":\"" + escapeJson(result.getLabel()) + "\","
                        + "\"probability\":\"" + percentFormat.format(result.getProbability() * 100) + "\""
                        + "}";

                sendResponse(exchange, 200, "application/json; charset=UTF-8", json);
            } catch (Exception ex) {
                sendResponse(exchange, 400, "application/json; charset=UTF-8",
                        "{\"error\":\"Please enter valid numeric values for every field.\"}");
            }
        }
    }

    private class ModelInfoHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String[] featureNames = model.getFeatureNames();
            StringBuilder featureArray = new StringBuilder("[");
            for (int i = 0; i < featureNames.length; i++) {
                if (i > 0) {
                    featureArray.append(",");
                }
                featureArray.append("\"").append(escapeJson(featureNames[i])).append("\"");
            }
            featureArray.append("]");

            String json = "{"
                    + "\"trainingSize\":" + model.getTrainingSize() + ","
                    + "\"accuracy\":\"" + percentFormat.format(model.getAccuracy() * 100) + "\","
                    + "\"features\":" + featureArray
                    + "}";
            sendResponse(exchange, 200, "application/json; charset=UTF-8", json);
        }
    }

    private class ThreatHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String method = exchange.getRequestMethod();
            if ("GET".equalsIgnoreCase(method)) {
                String search = extractQueryValue(exchange.getRequestURI().getRawQuery(), "search");
                sendResponse(exchange, 200, "application/json; charset=UTF-8", toThreatJson(search));
                return;
            }

            if ("POST".equalsIgnoreCase(method)) {
                Map<String, String> form = parseForm(readRequestBody(exchange.getRequestBody()));
                String ipAddress = safe(form.get("ipAddress"));
                String reputation = safe(form.get("reputation"));
                String category = safe(form.get("category"));

                if (ipAddress.isBlank() || reputation.isBlank() || category.isBlank()) {
                    sendResponse(exchange, 400, "application/json; charset=UTF-8",
                            "{\"error\":\"IP address, reputation, and category are required.\"}");
                    return;
                }

                Map<String, String> entry = new HashMap<>();
                entry.put("ipAddress", ipAddress);
                entry.put("reputation", reputation);
                entry.put("category", category);
                entry.put("lastSeen", "just now");
                threatEntries.add(0, entry);
                sendResponse(exchange, 200, "application/json; charset=UTF-8", toThreatJson(""));
                return;
            }

            if ("DELETE".equalsIgnoreCase(method)) {
                String ipAddress = safe(extractQueryValue(exchange.getRequestURI().getRawQuery(), "ipAddress"));
                if (ipAddress.isBlank()) {
                    sendResponse(exchange, 400, "application/json; charset=UTF-8",
                            "{\"error\":\"IP address is required.\"}");
                    return;
                }

                threatEntries.removeIf(entry -> ipAddress.equalsIgnoreCase(entry.get("ipAddress")));
                sendResponse(exchange, 200, "application/json; charset=UTF-8", toThreatJson(""));
                return;
            }

            sendResponse(exchange, 405, "text/plain; charset=UTF-8", "Method not allowed.");
        }
    }

    private String readRequestBody(InputStream inputStream) throws IOException {
        return new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
    }

    private Map<String, String> parseForm(String body) {
        Map<String, String> values = new HashMap<>();
        if (body == null || body.isBlank()) {
            return values;
        }

        String[] pairs = body.split("&");
        for (String pair : pairs) {
            String[] keyValue = pair.split("=", 2);
            String key = URLDecoder.decode(keyValue[0], StandardCharsets.UTF_8);
            String value = keyValue.length > 1
                    ? URLDecoder.decode(keyValue[1], StandardCharsets.UTF_8)
                    : "";
            values.put(key, value);
        }
        return values;
    }

    private String extractQueryValue(String query, String key) {
        if (query == null || query.isBlank()) {
            return "";
        }

        for (String pair : query.split("&")) {
            String[] keyValue = pair.split("=", 2);
            String currentKey = URLDecoder.decode(keyValue[0], StandardCharsets.UTF_8);
            if (currentKey.equals(key)) {
                return keyValue.length > 1
                        ? URLDecoder.decode(keyValue[1], StandardCharsets.UTF_8)
                        : "";
            }
        }
        return "";
    }

    private void seedThreatEntries() {
        threatEntries.add(createThreatEntry("1.2.3.4", "Malicious", "Botnet C&C", "2 hours ago"));
        threatEntries.add(createThreatEntry("103.45.21.11", "Suspicious", "Scanning Host", "1 day ago"));
        threatEntries.add(createThreatEntry("212.11.4.55", "Malicious", "Phishing Origin", "5 mins ago"));
        threatEntries.add(createThreatEntry("5.6.7.8", "Suspicious", "VPN/Proxy", "12 hours ago"));
    }

    private Map<String, String> createThreatEntry(String ipAddress, String reputation, String category, String lastSeen) {
        Map<String, String> entry = new HashMap<>();
        entry.put("ipAddress", ipAddress);
        entry.put("reputation", reputation);
        entry.put("category", category);
        entry.put("lastSeen", lastSeen);
        return entry;
    }

    private String toThreatJson(String search) {
        String filter = safe(search).toLowerCase();
        List<String> items = new ArrayList<>();
        for (Map<String, String> entry : threatEntries) {
            String ipAddress = entry.getOrDefault("ipAddress", "");
            if (!filter.isBlank() && !ipAddress.toLowerCase().contains(filter)) {
                continue;
            }

            items.add("{"
                    + "\"ipAddress\":\"" + escapeJson(ipAddress) + "\","
                    + "\"reputation\":\"" + escapeJson(entry.getOrDefault("reputation", "")) + "\","
                    + "\"category\":\"" + escapeJson(entry.getOrDefault("category", "")) + "\","
                    + "\"lastSeen\":\"" + escapeJson(entry.getOrDefault("lastSeen", "")) + "\""
                    + "}");
        }

        return "{\"items\":[" + String.join(",", items) + "]}";
    }

    private String safe(String value) {
        return value == null ? "" : value.trim();
    }

    private String guessContentType(Path file) {
        String name = file.getFileName().toString().toLowerCase();
        if (name.endsWith(".html")) {
            return "text/html; charset=UTF-8";
        }
        if (name.endsWith(".css")) {
            return "text/css; charset=UTF-8";
        }
        if (name.endsWith(".js")) {
            return "application/javascript; charset=UTF-8";
        }
        return "application/octet-stream";
    }

    private String escapeJson(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private void sendResponse(HttpExchange exchange, int status, String contentType, String body) throws IOException {
        sendResponse(exchange, status, contentType, body.getBytes(StandardCharsets.UTF_8));
    }

    private void sendResponse(HttpExchange exchange, int status, String contentType, byte[] body) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", contentType);
        headers.set("Access-Control-Allow-Origin", "*");
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream outputStream = exchange.getResponseBody()) {
            outputStream.write(body);
        }
    }
}
