# Intrusion Prediction Using ML in Java

This project is a plain Java website that predicts whether a network connection looks like an intrusion or normal traffic.

It does **not** use Maven or Gradle. You can run it in VS Code with the Java extension or with the included batch file.

## Features

- Pure Java project
- No external libraries
- Logistic regression model implemented from scratch
- SentinelScope-style web dashboard running on `http://localhost:9002`
- Sample CSV dataset included

## Project Structure

- `src/com/intrusion/app` - Java source files
- `static` - HTML, CSS, and JavaScript for the website
- `data/intrusion_dataset.csv` - sample training data
- `.vscode/tasks.json` - VS Code tasks to compile and run
- `run.bat` - quick launcher for Windows

## Run In VS Code

1. Open this folder in VS Code.
2. Make sure you have the Java extension installed.
3. Open the command palette.
4. Run `Tasks: Run Task`.
5. Choose `Run Intrusion App`.
6. Open `http://localhost:9002` in your browser.

## Run In Terminal

Use:

```bat
./run.bat
```

Or manually:

```bat
javac -d out src\com\intrusion\app\*.java
java -cp out com.intrusion.app.Main
```

Then open `http://localhost:9002`.

## Input Fields

- `duration`
- `src_bytes`
- `dst_bytes`
- `failed_logins`
- `wrong_fragment`
- `urgent`

Higher failed logins, wrong fragments, urgent packets, and unusually high source bytes generally push the model toward intrusion.

## Notes

- The dataset is a small educational sample.
- This is meant for a student project or demo in VS Code.
- You can improve accuracy by adding more training rows to `data/intrusion_dataset.csv`.
