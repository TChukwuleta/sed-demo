// const relay = "wss://nos.lol"; 
// 
const relay = "wss://relay.damus.io";
// const relay = "wss://relay.primal.net";// change this to test the other two
const ws = new WebSocket(relay);
const found = [];

ws.onopen = () => {
  console.log(`Connected to ${relay}, requesting kind 30078 events...`);
  ws.send(JSON.stringify(["REQ", "sedscan", { kinds: [30078] }]));
};

ws.onmessage = (msg) => {
  const data = JSON.parse(msg.data);
  if (data[0] === "EVENT") {
    const ev = data[2];
    const isSed = ev.tags.some(t => t[0] === "protocol" && t[1] === "sed") &&
                  ev.tags.some(t => t[0] === "d" && t[1] === "capability-signal");
    if (isSed) found.push(ev);
  } else if (data[0] === "EOSE") {
    console.log(`Relay says it's done. Real SeD capability signals found: ${found.length}`);
    console.log(JSON.stringify(found, null, 2));
    ws.close();
    process.exit(0);
  }
};

ws.onerror = (err) => {
  console.error("WebSocket error:", err.message || err);
  process.exit(1);
};