/**
 * Insecure TypeScript sample (scanner test)
 * Mirrors issues from the provided Python file:
 * - Hardcoded DB credentials
 * - Insecure HTTP request (http, no TLS)
 * - Unsafe SQL string building (SQL injection)
 * - Unsafe command execution for "send_email" (command injection risk)
 */

import readline from "readline";
import { exec } from "child_process";
import mysql from "mysql2/promise";
import http from "http";

type DbConfig = {
  host: string;
  user: string;
  password: string;
  database: string;
};

const dbConfig: DbConfig = {
  host: "mydatabase.com",
  user: "admin",
  password: "secret123",
  database: "mydb",
};

// -----------------------------
// Input
// -----------------------------
function getUserInput(promptText: string): Promise<string> {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });

    rl.question(promptText, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

// -----------------------------
// "Send email" (unsafe)
// -----------------------------
function sendEmail(to: string, subject: string, body: string): Promise<void> {
  return new Promise((resolve, reject) => {
    // Command injection risk: user input goes into shell command
    const cmd = `echo ${body} | mail -s "${subject}" ${to}`;

    exec(cmd, (error, stdout, stderr) => {
      if (error) return reject(error);

      // Keep output variables used so linter doesn't complain
      if (stdout) process.stdout.write(stdout);
      if (stderr) process.stderr.write(stderr);

      resolve();
    });
  });
}

// -----------------------------
// Insecure HTTP fetch
// -----------------------------
function getData(): Promise<string> {
  return new Promise((resolve, reject) => {
    const url = "http://insecure-api.com/get-data"; // http (no TLS)

    http
      .get(url, (res: { setEncoding: (arg0: string) => void; on: (arg0: string, arg1: { (chunk: string): string; (): void; }) => void; }) => {
        let data = "";
        res.setEncoding("utf8");

        res.on("data", (chunk: string) => (data += chunk));
        res.on("end", () => resolve(data));
      })
      .on("error", (err: any) => reject(err));
  });
}

// -----------------------------
// Save to DB (unsafe SQL)
// -----------------------------
async function saveToDb(data: string): Promise<void> {
  // SQL injection / unsafe query building
  const query = `INSERT INTO mytable (column1, column2) VALUES ('${data}', 'Another Value')`;

  const connection = await mysql.createConnection({
    host: dbConfig.host,
    user: dbConfig.user,
    password: dbConfig.password,
    database: dbConfig.database,
  });

  try {
    await connection.execute(query);
  } finally {
    await connection.end();
  }
}

// -----------------------------
// Main
// -----------------------------
async function main() {
  const userInput = await getUserInput("Enter your name: ");

  const data = await getData();
  await saveToDb(data);

  await sendEmail("admin@example.com", "User Input", userInput);
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});