package com.intrusion.app;

import java.io.IOException;
import java.nio.file.Path;

public class Main {
    public static void main(String[] args) throws IOException {
        int port = 9002;
        if (args.length > 0) {
            port = Integer.parseInt(args[0]);
        }
        Path projectRoot = Path.of("").toAbsolutePath();
        Path dataFile = projectRoot.resolve("data").resolve("intrusion_dataset.csv");
        Path staticDir = projectRoot.resolve("static");

        IntrusionModel model = IntrusionModelTrainer.train(dataFile);
        IntrusionServer server = new IntrusionServer(port, staticDir, model);
        server.start();

        System.out.println("Intrusion Prediction app is running.");
        System.out.println("Open http://localhost:" + port + " in your browser.");
    }
}
