const net = require('net');
const http = require('http');
const { WebSocketServer } = require('ws');
const { createHash } = require('crypto');

const PORT = process.env.PORT || 3000;
const UUID = process.env.UUID || 'ac6df1f7-3a05-4cde-9c05-88585efd28cf';

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  if (url.pathname === `/${UUID}`) {
    const host = req.headers.host;
    const config = getVLESSConfig(UUID, host);
    res.writeHead(200, { 'Content-Type': 'text/plain;charset=utf-8' });
    res.end(config);
  } else {
    res.writeHead(200);
    res.end(JSON.stringify({ status: 'ok' }));
  }
});

const wss = new WebSocketServer({ server });

wss.on('connection', (ws) => {
  let remoteSocket = null;
  let isDns = false;
  let headerSent = false;

  ws.on('message', (data) => {
    if (!Buffer.isBuffer(data)) data = Buffer.from(data);

    if (!remoteSocket && !isDns) {
      const result = processVlessHeader(data, UUID);
      if (result.hasError) {
        ws.close();
        return;
      }

      const { addressRemote, portRemote, rawDataIndex, vlessVersion, isUDP } = result;
      const vlessResponseHeader = Buffer.from([vlessVersion, 0]);
      const rawClientData = data.slice(rawDataIndex);

      if (isUDP && portRemote === 53) {
        handleDNS(ws, vlessResponseHeader, rawClientData);
        isDns = true;
        return;
      }

      remoteSocket = net.createConnection({ host: addressRemote, port: portRemote }, () => {
        remoteSocket.write(rawClientData);
      });

      remoteSocket.on('data', (chunk) => {
        if (ws.readyState === 1) {
          if (!headerSent) {
            ws.send(Buffer.concat([vlessResponseHeader, chunk]));
            headerSent = true;
          } else {
            ws.send(chunk);
          }
        }
      });

      remoteSocket.on('close', () => ws.close());
      remoteSocket.on('error', () => ws.close());

    } else if (remoteSocket) {
      remoteSocket.write(data);
    }
  });

  ws.on('close', () => {
    if (remoteSocket) remoteSocket.destroy();
  });
});

function processVlessHeader(buffer, uuid) {
  if (buffer.length < 24) return { hasError: true };

  const version = buffer[0];
  const uuidBytes = buffer.slice(1, 17);
  const parsedUUID = bufferToUUID(uuidBytes);

  if (parsedUUID !== uuid) return { hasError: true, message: 'invalid user' };

  const optLength = buffer[17];
  const command = buffer[18 + optLength];
  const isUDP = command === 2;

  if (command !== 1 && command !== 2) return { hasError: true, message: 'unsupported command' };

  const portIndex = 18 + optLength + 1;
  const portRemote = buffer.readUInt16BE(portIndex);

  const addressIndex = portIndex + 2;
  const addressType = buffer[addressIndex];
  let addressValueIndex = addressIndex + 1;
  let addressRemote = '';
  let addressLength = 0;

  if (addressType === 1) {
    addressLength = 4;
    addressRemote = Array.from(buffer.slice(addressValueIndex, addressValueIndex + 4)).join('.');
  } else if (addressType === 2) {
    addressLength = buffer[addressValueIndex];
    addressValueIndex += 1;
    addressRemote = buffer.slice(addressValueIndex, addressValueIndex + addressLength).toString();
  } else if (addressType === 3) {
    addressLength = 16;
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(buffer.readUInt16BE(addressValueIndex + i * 2).toString(16));
    }
    addressRemote = parts.join(':');
  } else {
    return { hasError: true, message: 'invalid address type' };
  }

  return {
    hasError: false,
    addressRemote,
    portRemote,
    rawDataIndex: addressValueIndex + addressLength,
    vlessVersion: version,
    isUDP,
  };
}

async function handleDNS(ws, vlessResponseHeader, data) {
  try {
    const resp = await fetch('https://1.1.1.1/dns-query', {
      method: 'POST',
      headers: { 'content-type': 'application/dns-message' },
      body: data,
    });
    const result = Buffer.from(await resp.arrayBuffer());
    const sizeBuf = Buffer.alloc(2);
    sizeBuf.writeUInt16BE(result.length);
    if (ws.readyState === 1) {
      ws.send(Buffer.concat([vlessResponseHeader, sizeBuf, result]));
    }
  } catch (e) {}
}

function bufferToUUID(buf) {
  const hex = buf.toString('hex');
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
}

function getVLESSConfig(uuid, host) {
  const vlessMain = `vless://${uuid}@${host}:443?encryption=none&security=tls&sni=${host}&fp=randomized&type=ws&host=${host}&path=%2F%3Fed%3D2048#${host}`;
  return `
################################################################
v2ray
---------------------------------------------------------------
${vlessMain}
---------------------------------------------------------------
################################################################
clash-meta
---------------------------------------------------------------
- type: vless
  name: ${host}
  server: ${host}
  port: 443
  uuid: ${uuid}
  network: ws
  tls: true
  udp: false
  sni: ${host}
  client-fingerprint: chrome
  ws-opts:
    path: "/?ed=2048"
    headers:
      host: ${host}
---------------------------------------------------------------
################################################################
`;
}

server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
