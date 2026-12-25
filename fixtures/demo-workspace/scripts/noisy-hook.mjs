// Intentional stdout pollution bug: logs debug text before JSON
import fs from "node:fs";

fs.readFileSync(0, "utf8");
console.log("debug: checking command...");
process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
