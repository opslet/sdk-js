// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import net from "node:net";

function encodeRemLen(n) {
  const bytes = [];
  do {
    let b = n % 128;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    bytes.push(b);
  } while (n > 0);
  return Buffer.from(bytes);
}

function topicMatches(filter, topic) {
  const fp = filter.split("/");
  const tp = topic.split("/");
  let i = 0;
  while (i < fp.length) {
    if (fp[i] === "#") return true;
    if (i >= tp.length) return false;
    if (fp[i] !== "+" && fp[i] !== tp[i]) return false;
    i += 1;
  }
  return i === tp.length;
}

export class MiniMqttBroker {
  constructor() {
    this.server = null;
    this.port = 0;
    this.clients = new Set();
    this.retained = new Map();
    this.connects = [];
    this.subscribes = [];
    this.holdConnack = false;
    this.holdSuback = false;
    this.heldConnacks = [];
    this.heldSubacks = [];
  }

  releaseConnacks() {
    const pending = this.heldConnacks.splice(0);
    for (const fn of pending) fn();
  }

  releaseSubacks() {
    const pending = this.heldSubacks.splice(0);
    for (const fn of pending) fn();
  }

  dropClient(clientId) {
    let dropped = 0;
    for (const cl of Array.from(this.clients)) {
      if (cl.clientId === clientId) {
        cl.sock.destroy();
        dropped += 1;
      }
    }
    return dropped;
  }

  async start() {
    this.server = net.createServer((sock) => this.handleSocket(sock));
    await new Promise((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    this.port = this.server.address().port;
    return this.port;
  }

  async stop() {
    for (const cl of this.clients) {
      cl.sock.destroy();
    }
    this.clients.clear();
    if (this.server) {
      await new Promise((resolve) => this.server.close(() => resolve()));
      this.server = null;
    }
  }

  sendPublish(cl, topic, payload, qos, retain) {
    const tBuf = Buffer.from(topic, "utf8");
    const parts = [Buffer.alloc(2), tBuf];
    parts[0].writeUInt16BE(tBuf.length, 0);
    if (qos > 0) {
      const pidBuf = Buffer.alloc(2);
      pidBuf.writeUInt16BE(cl.nextPid, 0);
      cl.nextPid = (cl.nextPid % 65535) + 1;
      parts.push(pidBuf);
    }
    parts.push(payload);
    const body = Buffer.concat(parts);
    const flags = (qos << 1) | (retain ? 1 : 0);
    const pkt = Buffer.concat([Buffer.from([0x30 | flags]), encodeRemLen(body.length), body]);
    if (!cl.sock.destroyed) {
      cl.sock.write(pkt);
    }
  }

  publishAll(topic, payload, qos, retain) {
    if (retain) {
      if (payload.length > 0) this.retained.set(topic, { payload, qos });
      else this.retained.delete(topic);
    }
    for (const cl of this.clients) {
      let bestQos = -1;
      for (const [flt, sq] of cl.subs.entries()) {
        if (topicMatches(flt, topic)) {
          bestQos = Math.max(bestQos, Math.min(qos, sq));
        }
      }
      if (bestQos >= 0) {
        this.sendPublish(cl, topic, payload, bestQos, false);
      }
    }
  }

  handleSocket(sock) {
    const cl = {
      sock,
      clientId: "",
      buf: Buffer.alloc(0),
      subs: new Map(),
      willTopic: null,
      willPayload: Buffer.alloc(0),
      willQos: 0,
      willRetain: false,
      cleanDisconnect: false,
      nextPid: 1,
    };
    this.clients.add(cl);

    const processPackets = () => {
      while (cl.buf.length >= 2) {
        let mult = 1;
        let remLen = 0;
        let idx = 1;
        let done = false;
        while (idx < cl.buf.length && idx <= 4) {
          const b = cl.buf[idx];
          remLen += (b & 0x7f) * mult;
          idx += 1;
          if ((b & 0x80) === 0) {
            done = true;
            break;
          }
          mult *= 128;
        }
        if (!done) return;
        const total = idx + remLen;
        if (cl.buf.length < total) return;

        const first = cl.buf[0];
        const pktType = (first >> 4) & 0x0f;
        const flags = first & 0x0f;
        const body = cl.buf.subarray(idx, total);
        cl.buf = cl.buf.subarray(total);

        if (pktType === 1) {
          let pos = 0;
          const plen = body.readUInt16BE(pos);
          pos += 2 + plen + 1;
          const cflags = body[pos];
          pos += 1 + 2;
          const cidLen = body.readUInt16BE(pos);
          pos += 2;
          cl.clientId = body.subarray(pos, pos + cidLen).toString("utf8");
          pos += cidLen;
          if (cflags & 0x04) {
            const wtLen = body.readUInt16BE(pos);
            pos += 2;
            cl.willTopic = body.subarray(pos, pos + wtLen).toString("utf8");
            pos += wtLen;
            const wmLen = body.readUInt16BE(pos);
            pos += 2;
            cl.willPayload = Buffer.from(body.subarray(pos, pos + wmLen));
            pos += wmLen;
            cl.willQos = (cflags >> 3) & 0x03;
            cl.willRetain = Boolean(cflags & 0x20);
          }
          this.connects.push(cl.clientId);
          const sendConnack = () => {
            if (!sock.destroyed) {
              sock.write(Buffer.from([0x20, 0x02, 0x00, 0x00]));
            }
          };
          if (this.holdConnack) {
            this.heldConnacks.push(sendConnack);
          } else {
            sendConnack();
          }
        } else if (pktType === 3) {
          const qos = (flags >> 1) & 0x03;
          const retain = Boolean(flags & 0x01);
          const tlen = body.readUInt16BE(0);
          let pos = 2;
          const topic = body.subarray(pos, pos + tlen).toString("utf8");
          pos += tlen;
          let pid = 0;
          if (qos > 0) {
            pid = body.readUInt16BE(pos);
            pos += 2;
          }
          const payload = Buffer.from(body.subarray(pos));
          if (qos === 1) {
            const puback = Buffer.from([0x40, 0x02, (pid >> 8) & 0xff, pid & 0xff]);
            sock.write(puback);
          }
          this.publishAll(topic, payload, qos, retain);
        } else if (pktType === 8) {
          const pid = body.readUInt16BE(0);
          let pos = 2;
          const granted = [];
          const added = [];
          while (pos < body.length) {
            const flen = body.readUInt16BE(pos);
            pos += 2;
            const flt = body.subarray(pos, pos + flen).toString("utf8");
            pos += flen;
            const rq = body[pos] & 0x03;
            pos += 1;
            const g = Math.min(rq, 1);
            cl.subs.set(flt, g);
            granted.push(g);
            added.push([flt, g]);
          }
          this.subscribes.push({ clientId: cl.clientId, topics: added.map(([flt]) => flt) });
          const sb = Buffer.concat([Buffer.from([(pid >> 8) & 0xff, pid & 0xff]), Buffer.from(granted)]);
          const sendSuback = () => {
            if (sock.destroyed) return;
            sock.write(Buffer.concat([Buffer.from([0x90]), encodeRemLen(sb.length), sb]));
            for (const [flt, g] of added) {
              for (const [rt, { payload, qos }] of this.retained.entries()) {
                if (topicMatches(flt, rt)) {
                  this.sendPublish(cl, rt, payload, Math.min(g, qos), true);
                }
              }
            }
          };
          if (this.holdSuback) {
            this.heldSubacks.push(sendSuback);
          } else {
            sendSuback();
          }
        } else if (pktType === 12) {
          sock.write(Buffer.from([0xd0, 0x00]));
        } else if (pktType === 14) {
          cl.cleanDisconnect = true;
          sock.end();
        }
      }
    };

    sock.on("data", (chunk) => {
      cl.buf = cl.buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([cl.buf, chunk]);
      processPackets();
    });

    sock.on("close", () => {
      this.clients.delete(cl);
      if (!cl.cleanDisconnect && cl.willTopic) {
        this.publishAll(cl.willTopic, cl.willPayload, cl.willQos, cl.willRetain);
      }
    });

    sock.on("error", () => {});
  }
}
