package com.intrusion.app;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public final class IntrusionModelTrainer {
    private IntrusionModelTrainer() {
    }

    public static IntrusionModel train(Path csvPath) throws IOException {
        List<String> lines = Files.readAllLines(csvPath);
        if (lines.size() < 3) {
            throw new IllegalStateException("Dataset must contain a header and sample rows.");
        }

        String[] header = lines.get(0).split(",");
        int featureCount = header.length - 1;
        String[] featureNames = new String[featureCount];
        System.arraycopy(header, 0, featureNames, 0, featureCount);

        List<IntrusionRecord> records = new ArrayList<>();
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (line.isEmpty()) {
                continue;
            }

            String[] parts = line.split(",");
            double[] features = new double[featureCount];
            for (int j = 0; j < featureCount; j++) {
                features[j] = Double.parseDouble(parts[j].trim());
            }
            int label = Integer.parseInt(parts[featureCount].trim());
            records.add(new IntrusionRecord(features, label));
        }

        double[] means = new double[featureCount];
        for (IntrusionRecord record : records) {
            for (int i = 0; i < featureCount; i++) {
                means[i] += record.getFeatures()[i];
            }
        }
        for (int i = 0; i < featureCount; i++) {
            means[i] /= records.size();
        }

        double[] stdDevs = new double[featureCount];
        for (IntrusionRecord record : records) {
            for (int i = 0; i < featureCount; i++) {
                double diff = record.getFeatures()[i] - means[i];
                stdDevs[i] += diff * diff;
            }
        }
        for (int i = 0; i < featureCount; i++) {
            stdDevs[i] = Math.sqrt(stdDevs[i] / records.size());
            if (stdDevs[i] == 0) {
                stdDevs[i] = 1.0;
            }
        }

        double[] weights = new double[featureCount];
        double bias = 0.0;
        double learningRate = 0.12;
        int epochs = 3500;

        for (int epoch = 0; epoch < epochs; epoch++) {
            for (IntrusionRecord record : records) {
                double[] normalized = normalize(record.getFeatures(), means, stdDevs);
                double prediction = sigmoid(dot(normalized, weights) + bias);
                double error = prediction - record.getLabel();

                for (int i = 0; i < featureCount; i++) {
                    weights[i] -= learningRate * error * normalized[i];
                }
                bias -= learningRate * error;
            }
        }

        int correct = 0;
        for (IntrusionRecord record : records) {
            double[] normalized = normalize(record.getFeatures(), means, stdDevs);
            double prediction = sigmoid(dot(normalized, weights) + bias);
            int predictedClass = prediction >= 0.5 ? 1 : 0;
            if (predictedClass == record.getLabel()) {
                correct++;
            }
        }

        double accuracy = (double) correct / records.size();
        return new IntrusionModel(featureNames, means, stdDevs, weights, bias, records.size(), accuracy);
    }

    private static double[] normalize(double[] values, double[] means, double[] stdDevs) {
        double[] normalized = new double[values.length];
        for (int i = 0; i < values.length; i++) {
            normalized[i] = (values[i] - means[i]) / stdDevs[i];
        }
        return normalized;
    }

    private static double dot(double[] left, double[] right) {
        double sum = 0.0;
        for (int i = 0; i < left.length; i++) {
            sum += left[i] * right[i];
        }
        return sum;
    }

    private static double sigmoid(double value) {
        return 1.0 / (1.0 + Math.exp(-value));
    }
}
