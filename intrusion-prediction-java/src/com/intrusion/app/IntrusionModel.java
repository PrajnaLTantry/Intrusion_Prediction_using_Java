package com.intrusion.app;

public class IntrusionModel {
    private final String[] featureNames;
    private final double[] means;
    private final double[] stdDevs;
    private final double[] weights;
    private final double bias;
    private final int trainingSize;
    private final double accuracy;

    public IntrusionModel(
            String[] featureNames,
            double[] means,
            double[] stdDevs,
            double[] weights,
            double bias,
            int trainingSize,
            double accuracy) {
        this.featureNames = featureNames;
        this.means = means;
        this.stdDevs = stdDevs;
        this.weights = weights;
        this.bias = bias;
        this.trainingSize = trainingSize;
        this.accuracy = accuracy;
    }

    public PredictionResult predict(double[] rawFeatures) {
        double[] normalized = new double[rawFeatures.length];
        for (int i = 0; i < rawFeatures.length; i++) {
            double std = stdDevs[i] == 0 ? 1.0 : stdDevs[i];
            normalized[i] = (rawFeatures[i] - means[i]) / std;
        }

        double score = bias;
        for (int i = 0; i < normalized.length; i++) {
            score += normalized[i] * weights[i];
        }

        double probability = sigmoid(score);
        String label = probability >= 0.5 ? "Intrusion" : "Normal";
        return new PredictionResult(label, probability);
    }

    public String[] getFeatureNames() {
        return featureNames;
    }

    public int getTrainingSize() {
        return trainingSize;
    }

    public double getAccuracy() {
        return accuracy;
    }

    private double sigmoid(double value) {
        return 1.0 / (1.0 + Math.exp(-value));
    }
}
