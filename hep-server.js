/*
 * High-Performance HEPv3 / Raw SIP / Raw RTCP Capture Server
 *
 * V20 (This version):
 * - CRITICAL FIX: The `parseRegistrationData` function
 * has been corrected based on user feedback.
 * - It will now *only* extract the username from the
 * `Authorization` header's `username` field.
 * - It no longer uses incorrect fallbacks to the `From`
 * or `Contact` headers. This ensures the `auth_user`
 * column only contains the true authenticated user.
 */

const dgram = require('dgram');
const mysql = require('mysql2/promise');

// --- Configuration ---
const CAPTURE_PORT = 9060;
const CAPTURE_HOST = '0.0.0.0';

const DB_CONFIG = {
  host: '127.0.0.1',
  user: 'homer',
  password: 'homer123',
  database: 'hep',
  connectionLimit: 20, 
  waitForConnections: true,
  queueLimit: 0,
  namedPlaceholders: true
};

// Batching configuration
const BATCH_INTERVAL = 2000; // 2 seconds
const MAX_BATCH_SIZE = 1000; // Max items per batch

// --- Globals ---
let dbPool;
const server = dgram.createSocket('udp4');

// Batching Queues
let sipQueue = [];
let rtcpQueue = [];
let registrationQueue = [];
let correlationQueue = new Map(); 

// --- Pre-compiled Regex ---
const HEADER_PARSERS = {
  callId: /^(?:Call-ID|i): (.*)$/im,
  from: /^(?:From|f): .*?<sip:([^@>]+)@/im,
  to: /^(?:To|t): .*?<sip:([^@>]+)@/im,
  expires: /^Expires: (.*)$/im,
  contact: /^(?:Contact|m): .*?(expires=([0-9]+))/im,
  authUser: /^Authorization: .*?username="([^"]+)"/im,
  baTraceId: /^X-BA-TraceId: (.*)$/im,
  baCallId: /^X-BA-CallId: (.*)$/im
};

// --- Main Application ---

/**
 * Main application start function.
 */
async function main() {
  // 1. Connect to Database
  try {
    dbPool = mysql.createPool(DB_CONFIG);
    await dbPool.query('SELECT 1');
    console.log('[DB] Successfully connected to MariaDB pool.');
  } catch (e) {
    console.error('[DB] FATAL: Failed to connect to MariaDB:', e.message);
    process.exit(1);
  }

  // 2. Start ONE Batch Timer
  setInterval(flushAllBatches, BATCH_INTERVAL);

  // 3. Configure UDP Server Listeners
  server.on('error', (err) => {
    console.error(`[UDP] Server error:\n${err.stack}`);
    server.close();
  });

  server.on('listening', () => {
    const address = server.address();
    console.log(`[UDP] Server listening on ${address.address}:${address.port}`);
  });

  server.on('message', (msg, rinfo) => {
    const hepPacket = parseHepPacket(msg);

    if (hepPacket) {
      // It's a valid HEP3 packet
      try {
        processHepPayload(hepPacket);
      } catch (e) {
        console.error(`[HEP] Error processing payload: ${e.message}`, e.stack);
      }
    } else {
      // It's NOT a HEP3 packet. Try to parse it as raw SIP or RTCP.
      processRawPacket(msg, rinfo);
    }
  });

  // 4. Bind UDP Server
  server.bind(CAPTURE_PORT, CAPTURE_HOST);
}

// --- HEPv3 Packet Processing ---

/**
 * Tries to parse a buffer as a HEPv3 packet.
 * V19: Correctly parses inet4-addr and inet6-addr.
 * @param {Buffer} msg
 * @returns {object | null}
 */
function parseHepPacket(msg) {
  try {
    // --- [Check 1] ---
    if (msg.length < 6) return null;
    
    const magic = msg.toString('utf8', 0, 4);
    if (magic !== 'HEP3') return null;

    const totalLength = msg.readUInt16BE(4);

    // --- [Check 2] ---
    if (totalLength > msg.length) {
      console.warn(`[HEP] Discarding incomplete packet. Stated length ${totalLength}, but buffer is ${msg.length}.`);
      return null;
    }
    
    // --- [Check 3] ---
    if (totalLength < 6) {
        console.warn(`[HEP] Discarding corrupt packet. Stated length ${totalLength} is < 6.`);
        return null;
    }

    const hepData = msg.subarray(0, totalLength);
    let offset = 6;
    const hepMsg = {
      rcinfo: {},
      payload: null
    };

    while (offset < totalLength) {
      // --- [Check 4] ---
      if (offset + 6 > totalLength) {
          console.warn(`[HEP] Discarding corrupt packet. Not enough bytes left for chunk header. Offset: ${offset}, Total: ${totalLength}`);
          return null;
      }
        
      const vendorId = hepData.readUInt16BE(offset);
      const chunkType = hepData.readUInt16BE(offset + 2);
      const chunkLength = hepData.readUInt16BE(offset + 4);

      // --- [Check 5] ---
      if (chunkLength < 6) {
          console.warn(`[HEP] Discarding corrupt chunk. Length ${chunkLength} is < 6. Offset: ${offset}`);
          return null;
      }

      // --- [Check 6] ---
      if (offset + chunkLength > totalLength) {
        console.warn(`[HEP] Discarding corrupt chunk. Chunk length ${chunkLength} extends past total packet length ${totalLength}. Offset: ${offset}`);
        return null;
      }

      const chunkData = hepData.subarray(offset + 6, offset + chunkLength);
      const payloadLength = chunkLength - 6;

      // --- [V19 FIX: Spec-compliant IP Parsing] ---
      switch (vendorId) {
        case 0: // Generic HEP Vendor
          switch (chunkType) {
            case 1: // IP Protocol Family
              if (payloadLength < 1) break; 
              hepMsg.rcinfo.ip_family = chunkData.readUInt8(0);
              break;
            case 2: // IP Protocol ID
              if (payloadLength < 1) break; 
              hepMsg.rcinfo.ip_protocol = chunkData.readUInt8(0);
              break;
            case 3: // IPv4 Source IP (inet4-addr)
              if (payloadLength < 4) break;
              hepMsg.rcinfo.src_ip = `${chunkData[0]}.${chunkData[1]}.${chunkData[2]}.${chunkData[3]}`;
              break;
            case 4: // IPv4 Destination IP (inet4-addr)
              if (payloadLength < 4) break;
              hepMsg.rcinfo.dst_ip = `${chunkData[0]}.${chunkData[1]}.${chunkData[2]}.${chunkData[3]}`;
              break;
            case 5: // IPv6 Source IP (inet6-addr)
              if (payloadLength < 16) break;
              hepMsg.rcinfo.src_ip = chunkData.toString('hex').match(/.{1,4}/g).join(':');
              break;
            case 6: // IPv6 Destination IP (inet6-addr)
              if (payloadLength < 16) break;
              hepMsg.rcinfo.dst_ip = chunkData.toString('hex').match(/.{1,4}/g).join(':');
              break;
            case 7: // Source Port
              if (payloadLength < 2) break; 
              hepMsg.rcinfo.src_port = chunkData.readUInt16BE(0);
              break;
            case 8: // Destination Port
              if (payloadLength < 2) break; 
              hepMsg.rcinfo.dst_port = chunkData.readUInt16BE(0);
              break;
            case 9: // Protocol Type (1=SIP, 5=RTCP)
              if (payloadLength < 1) break; 
              hepMsg.rcinfo.protocol_type = chunkData.readUInt8(0);
              break;
            case 10: // Capture Agent ID
              if (payloadLength < 4) break; 
              hepMsg.rcinfo.capture_id = chunkData.readUInt32BE(0);
              break;
            case 15: // Payload
              hepMsg.payload = chunkData;
              break;
            case 17: // Correlation ID
              hepMsg.rcinfo.correlation_id = chunkData.toString('utf8');
              break;
          }
          break;
      }
      
      offset += chunkLength; // Move to the next chunk
    }
    return hepMsg;
  } catch (e) {
    console.error('[HEP] Error parsing HEP packet:', e.message, e.stack);
    return null;
  }
}

/**
 * Routes a valid HEPv3 packet to the correct processor (SIP or RTCP).
 * V17: Adds fallback logic to find Correlation ID from Call-ID.
 * @param {object} hepMsg - Parsed HEP message
 */
function processHepPayload(hepMsg) {
  // --- [V17 FIX: CORRELATION ID FALLBACK] ---
  let correlationId = hepMsg.rcinfo.correlation_id;

  if (!correlationId) {
      console.warn('[HEP] No Correlation ID (chunk 17) found. Attempting fallback: Parsing Call-ID from SIP payload...');
      if (!hepMsg.payload) {
          console.error('[HEP] Fallback failed: Packet has no payload (chunk 15). Discarding.');
          return;
      }
      
      const rawMsg = hepMsg.payload.toString('utf8');
      const callIdMatch = rawMsg.match(HEADER_PARSERS.callId);
      const sipCallId = callIdMatch ? callIdMatch[1].trim() : null;

      if (!sipCallId) {
           console.error('[HEP] Fallback failed: Could not parse Call-ID from SIP payload. Discarding.');
           return;
      }
      
      console.log(`[HEP] Fallback successful. Using Call-ID as Correlation ID: ${sipCallId}`);
      correlationId = sipCallId;
      // Manually add it to the rcinfo for downstream functions
      hepMsg.rcinfo.correlation_id = sipCallId;
  }
  // --- [END V17 FIX] ---
  
  if (!hepMsg.payload) {
    console.warn(`[HEP] Discarding packet with Correlation ID ${correlationId}: No payload chunk (type 15) found.`);
    return;
  }

  if (!correlationQueue.has(correlationId)) {
    const ts = (hepMsg.rcinfo.ts_sec || 0) * 1000 + (hepMsg.rcinfo.ts_usec || 0) / 1000;
    correlationQueue.set(correlationId, {
      correlation_id: correlationId,
      first_seen: toSqlDateTime(new Date(ts || Date.now()))
    });
  }

  // --- [V13 FIX: Content-First Routing] ---
  const payloadString = hepMsg.payload.toString('utf8').trim();
  const isJson = payloadString.startsWith('{') && payloadString.endsWith('}');

  if (isJson) {
    // This is an RTCP packet, regardless of what protocol_type says.
    if (hepMsg.rcinfo.protocol_type === 1) {
      console.warn(`[HEP] Processing mislabeled packet: protocol_type=1 (SIP) but payload is JSON. Treating as RTCP. Sender: ${hepMsg.rcinfo.src_ip || 'unknown'}`);
    }
    const rtcpDataArray = processRtcpPayload(hepMsg, payloadString); // Pass in the string
    if (rtcpDataArray) {
      rtcpDataArray.forEach(report => {
        rtcpQueue.push(report);
      });
      if (rtcpQueue.length >= MAX_BATCH_SIZE) flushAllBatches();
    }
  } else {
    // This is (almost certainly) a SIP packet.
    if (hepMsg.rcinfo.protocol_type === 5) {
      console.warn(`[HEP] Processing mislabeled packet: protocol_type=5 (RTCP) but payload is SIP. Treating as SIP. Sender: ${hepMsg.rcinfo.src_ip || 'unknown'}`);
    }
    const sipData = parseSipPayload(hepMsg.payload, hepMsg.rcinfo);
    if (sipData) {
      routeSipData(sipData);
    }
  }
}

/**
 * [V14] Calculates a "pseudo-MOS" score (1.0-4.5) based on
 * jitter and packet loss using a simplified E-model.
 * @param {number} jitter - Jitter in milliseconds.
 * @param {number} packetLoss - Packet loss percentage (0-100).
 * @returns {number} A MOS-like score.
 */
function calculatePseudoMOS(jitter, packetLoss) {
  // G.711 codec assumed
  const R_0 = 93.2; // Base R-factor for G.711
  
  // Calculate jitter impact (Ie)
  let Ie = 0;
  if (jitter > 20) {
    Ie = (jitter - 20) * 0.3; // Penalty for jitter > 20ms
  }

  // Calculate packet loss impact (Ipl)
  const Ipl = packetLoss * 4;
  
  // Calculate the final R-Factor
  const Idd = 5; 
  let R = R_0 - Ie - Ipl - Idd;

  if (R < 0) R = 0;
  if (R > 100) R = 100;

  // Convert R-Factor to MOS score
  let mos = 1 + (0.035 * R) + (R * (R - 60) * (100 - R) * 0.000007);
  
  if (mos < 1.0) mos = 1.0;
  if (mos > 4.5) mos = 4.5;
  
  return parseFloat(mos.toFixed(2));
}


/**
 * Processes a HEPv3 RTCP payload.
 * V14: Now calculates a MOS score if one is not provided.
 * @param {object} msg - Parsed HEP message
 * @param {string} [payloadString] - The already-decoded payload string (optional)
 * @returns {Array<object> | null} - Array of RtcpData objects or null
 */
function processRtcpPayload(msg, payloadString) {
  if (!payloadString) {
      if (!msg.payload) return null;
      payloadString = msg.payload.toString('utf-8');
  }

  let rtcpReports;
  try {
    rtcpReports = JSON.parse(payloadString);
  } catch (e) {
    console.error('Failed to parse RTCP JSON:', e.message, 'Payload:', payloadString);
    return null;
  }

  let reportsToProcess = [];
  if (Array.isArray(rtcpReports)) {
    reportsToProcess = rtcpReports;
  } else if (rtcpReports && typeof rtcpReports === 'object') {
    reportsToProcess = [rtcpReports]; 
  } else {
    console.warn('Received unknown RTCP JSON structure. Discarding.', payloadString);
    return null;
  }

  const hepTs = (msg.rcinfo.ts_sec || 0) * 1000 + (msg.rcinfo.ts_usec || 0) / 1000;
  let createTime = toSqlDateTime(new Date(hepTs || Date.now()));
  let ntpTimestampFound = false;

  const processedReports = [];

  for (const report of reportsToProcess) {
    let reportType = null, packetLoss = null, jitter = null, mosScore = null;
    const correlationId = msg.rcinfo.correlation_id;

    if (!ntpTimestampFound && report.sender_information && report.sender_information.ntp_timestamp_sec) {
      try {
        const ntpSec = report.sender_information.ntp_timestamp_sec;
        const ntpUsec = report.sender_information.ntp_timestamp_usec || 0;
        const NTP_UNIX_OFFSET = 2208988800; 

        if (ntpSec > NTP_UNIX_OFFSET) {
            const unixSec = ntpSec - NTP_UNIX_OFFSET;
            const unixMs = (ntpUsec / 4294967296) * 1000;
            const finalTimestamp = (unixSec * 1000) + unixMs;
            createTime = toSqlDateTime(new Date(finalTimestamp));
            ntpTimestampFound = true; 
        }
      } catch(e) {
        console.warn('Could not parse NTP timestamp, falling back to HEP timestamp.', e.message);
      }
    }

    if (report.VoIPMetricsReport) {
      reportType = 'RTCP-XR';
      const metrics = report.VoIPMetricsReport;
      if (metrics.RTPMetrics) {
        packetLoss = metrics.RTPMetrics.PacketLoss;
        jitter = metrics.RTPMetrics.Jitter;
      }
      if (metrics.QoEMetrics) {
        mosScore = metrics.QoEMetrics.MOS;
      }
    } else if (report.report_blocks && Array.isArray(report.report_blocks)) {
      reportType = `RTCP-${report.type === 200 ? 'SR' : report.type === 201 ? 'RR' : 'Report'}`;
      const block = report.report_blocks[0];
      if (block) {
        // --- [V14] Calculate MOS if not provided ---
        const jitterMs = (block.ia_jitter || 0) / 8; // G.711 at 8000Hz
        const lossPercent = ((block.fraction_lost || 0) / 256) * 100;
        
        packetLoss = block.packets_lost; 
        jitter = jitterMs; 
        
        if (mosScore === null) { // Only calculate if not already set by XR
          mosScore = calculatePseudoMOS(jitterMs, lossPercent);
        }
        // --- [End V14] ---
      }
    } else {
      // Don't warn, this is fine
    }

    processedReports.push({
      create_time: createTime,
      correlation_id: msg.rcinfo.correlation_id,
      report_type: reportType || 'RTCP-JSON', 
      packet_loss: packetLoss,
      jitter: jitter,
      mos_score: mosScore,
      raw_json: JSON.stringify(report)
    });
  }

  return processedReports.length > 0 ? processedReports : null;
}

// --- Raw Packet Processing ---

/**
 * [V16] Reverted `processRawPacket`.
 * We no longer parse Via/SDP. We use rinfo and 0.0.0.0.
 * This is the most stable way to handle unknown `t_replicate` packets.
 * @param {Buffer} msg
 * @param {object} rinfo
 */
function processRawPacket(msg, rinfo) {
  const payload = msg.toString('utf8');
  const sipStartIndex = payload.search(/(INVITE|REGISTER|SUBSCRIBE|NOTIFY|OPTIONS|BYE|ACK|CANCEL|SIP\/2\.0) /);

  if (sipStartIndex !== -1) {
    const cleanPayload = payload.substring(sipStartIndex);
    
    // --- [V16] Reverted to V14 logic ---
    const mockRcinfo = {
      src_ip: rinfo.address, // Kamailio's IP
      src_port: rinfo.port,
      dst_ip: '0.0.0.0', // Unknown destination
      dst_port: 0,       
      ts_sec: Math.floor(Date.now() / 1000),
      ts_usec: (Date.now() % 1000) * 1000,
    };
    // --- [End V16] ---

    const sipData = parseSipPayload(Buffer.from(cleanPayload), mockRcinfo, true);
    if (sipData) {
      if (!correlationQueue.has(sipData.correlation_id)) {
        correlationQueue.set(sipData.correlation_id, {
          correlation_id: sipData.correlation_id,
          first_seen: sipData.create_time
        });
      }
      routeSipData(sipData);
    }
  } else if (payload.startsWith('{') || payload.startsWith('[')) {
    console.warn(`[RAW] Received Raw JSON, likely RTCP, from ${rinfo.address}:${rinfo.port}. DISCARDING. Fix rtpengine.conf to send HEPv3.`);
  } else {
    // console.warn(`[RAW] Discarding invalid packet from ${rinfo.address}:${rinfo.port}. Not HEP3 or recognizable Raw SIP.`);
  }
}

// --- Common SIP Processing ---

/**
 * Parses a SIP payload (from HEP or Raw) and routes it to the correct queue.
 * @param {Buffer} payloadBuffer - The buffer containing the raw SIP message.
 * @param {object} rcinfo - The rcinfo object (either real from HEP or mocked from Raw).
 * @param {boolean} [isRaw=false] - Flag indicating if this is a raw SIP packet.
 * @returns {object | null} - A data object for the DB, or null if invalid.
 */
function parseSipPayload(payloadBuffer, rcinfo, isRaw = false) {
  if (!payloadBuffer) return null;
  const rawMsg = payloadBuffer.toString('utf8');
  
  // --- [V12 FIX] ---
  const trimmedMsg = rawMsg.trim();
  if (trimmedMsg.startsWith('{') && trimmedMsg.endsWith('}')) {
      // This is now handled by the V13 content-first router.
      // This check is redundant but acts as a good safeguard.
      console.warn(`[SIP PARSER] Discarding packet: payload is JSON but was routed to SIP parser. Sender: ${rcinfo.src_ip || 'unknown'}`);
      return null;
  }
  // --- [END V12 FIX] ---

  const callIdMatch = rawMsg.match(HEADER_PARSERS.callId);
  const sipCallId = callIdMatch ? callIdMatch[1].trim() : null;

  if (!sipCallId) {
    console.warn(`[SIP PARSER] Discarding SIP packet: No Call-ID header found. Packet preview:`, rawMsg.substring(0, 200));
    return null;
  }
  
  // [V17] Use correlation_id from rcinfo (which V17 now guarantees exists)
  const correlationId = rcinfo.correlation_id || sipCallId;

  const firstLine = rawMsg.substring(0, rawMsg.indexOf('\r\n'));
  let method = null;
  let replyReason = null;
  let ruri = null;

  if (firstLine.startsWith('SIP/2.0')) {
    const parts = firstLine.split(' ');
    if (parts.length > 2) {
      method = `R-${parts[1]}`;
      replyReason = parts.slice(2).join(' ');
    }
  } else {
    const parts = firstLine.split(' ');
    if (parts.length > 1) {
      method = parts[0];
      ruri = parts[1];
    }
  }
  
  if (method === 'OPTIONS' || (method === 'R-200' && rawMsg.match(/^CSeq: \d+ OPTIONS$/im))) {
      // console.log('[FILTER] Discarding OPTIONS packet.');
      return null;
  }

  const fromMatch = rawMsg.match(HEADER_PARSERS.from);
  const fromUser = fromMatch ? fromMatch[1].trim() : null;

  const toMatch = rawMsg.match(HEADER_PARSERS.to);
  const toUser = toMatch ? toMatch[1].trim() : null;
  
  const traceIdMatch = rawMsg.match(HEADER_PARSERS.baTraceId);
  const xBaTraceId = traceIdMatch ? traceIdMatch[1].trim() : null;

  const callIdMatchV2 = rawMsg.match(HEADER_PARSERS.baCallId);
  const xBaCallId = callIdMatchV2 ? callIdMatchV2[1].trim() : null;

  const ts = (rcinfo.ts_sec || 0) * 1000 + (rcinfo.ts_usec || 0) / 1000;
  const createTime = toSqlDateTime(new Date(ts || Date.now()));

  // --- [V18 FIX] ---
  // Provide fallbacks for all rcinfo fields, as minimal
  // HEP packets (from siptrace.so) may omit them.
  const sourceIP = rcinfo.src_ip || '0.0.0.0';
  const sourcePort = rcinfo.src_port || 0;
  const destIP = rcinfo.dst_ip || '0.0.0.0';
  const destPort = rcinfo.dst_port || 0;
  // --- [END V18 FIX] ---

  return {
    create_time: createTime,
    correlation_id: correlationId,
    source_ip: sourceIP,
    source_port: sourcePort,
    dest_ip: destIP,
    dest_port: destPort,
    method: method,
    reply_reason: replyReason,
    ruri: ruri,
    from_user: fromUser,
    to_user: toUser,
    sip_call_id: sipCallId,
    raw_msg: rawMsg,
    x_ba_trace_id: xBaTraceId,
    x_ba_call_id: xBaCallId,
  };
}

/**
 * Routes a parsed SIP data object to the correct queue (Registration or main SIP).
 * @param {object} sipData - The parsed SIP data.
 */
function routeSipData(sipData) {
  if (sipData.method === 'REGISTER' || (sipData.method && sipData.method.startsWith('R-') && sipData.raw_msg.match(/^CSeq: \d+ REGISTER$/im))) {
    const regData = parseRegistrationData(sipData);
    if (regData) {
      registrationQueue.push(regData);
      if (registrationQueue.length >= MAX_BATCH_SIZE) flushAllBatches();
    }
  } else {
    sipQueue.push(sipData);
    if (sipQueue.length >= MAX_BATCH_SIZE) flushAllBatches();
  }
}

/**
 * [V20 FIX] Extracts registration-specific data from a SIP packet.
 * Now *only* uses the Authorization header for the username.
 * @param {object} sipData - The parsed SIP data.
 * @returns {object | null} - A data object for the registration table.
 */
function parseRegistrationData(sipData) {
  let authUser = null, expires = 0;

  // --- [V20 FIX] ---
  // Only use the Authorization header to find the username.
  // Do not fall back to Contact or From.
  let authMatch = sipData.raw_msg.match(HEADER_PARSERS.authUser);
  if (authMatch) {
    authUser = authMatch[1].trim();
  }
  // --- [END V20 FIX] ---

  let expiresMatch = sipData.raw_msg.match(HEADER_PARSERS.expires);
  if (expiresMatch) {
    expires = parseInt(expiresMatch[1].trim(), 10);
  } else {
    let contactMatch = sipData.raw_msg.match(HEADER_PARSERS.contact);
    if (contactMatch && contactMatch[2]) {
      expires = parseInt(contactMatch[2].trim(), 10);
    }
  }

  // If we couldn't find an auth_user (e.g., first REGISTER), discard.
  if (!authUser) {
    console.warn('[REGISTER] Discarding REGISTER: No Authorization header found.');
    return null;
  }
  
  return {
    create_time: sipData.create_time,
    correlation_id: sipData.correlation_id,
    auth_user: authUser,
    expires: isNaN(expires) ? 0 : expires,
    source_ip: sipData.source_ip,
    source_port: sipData.source_port,
    raw_msg: sipData.raw_msg
  };
}


// --- Database Batch Flushes (Atomic Transaction) ---

/**
 * Flushes all queues (Correlation, SIP, RTCP) in a single atomic transaction.
 */
async function flushAllBatches() {
  const correlationBatch = Array.from(correlationQueue.values());
  const sipBatch = sipQueue;
  const rtcpBatch = rtcpQueue;
  const registrationBatch = registrationQueue;

  correlationQueue.clear();
  sipQueue = [];
  rtcpQueue = [];
  registrationQueue = [];

  if (correlationBatch.length === 0 && sipBatch.length === 0 && rtcpBatch.length === 0 && registrationBatch.length === 0) {
    return;
  }

  // console.log(`[DB] Starting atomic flush: ${correlationBatch.length} corr, ${sipBatch.length} SIP, ${rtcpBatch.length} RTCP, ${registrationBatch.length} REG...`);

  let conn;
  try {
    conn = await dbPool.getConnection();
    await conn.beginTransaction();

    // 1. Flush Correlation IDs FIRST
    if (correlationBatch.length > 0) {
      const sql = 'INSERT IGNORE INTO call_correlation (correlation_id, first_seen) VALUES ?';
      const values = correlationBatch.map(item => [item.correlation_id, item.first_seen]);
      await conn.query(sql, [values]);
    }

    // 2. Flush SIP Batch SECOND
    if (sipBatch.length > 0) {
      const preparedSql = `
        INSERT INTO sip_capture_data (
          create_time, 
          correlation_ref_id,
          source_ip, source_port, dest_ip, dest_port,
          method, reply_reason, ruri, from_user, to_user, sip_call_id,
          x_ba_trace_id, x_ba_call_id, raw_msg
        )
        SELECT
          ?,
          (SELECT id FROM call_correlation WHERE correlation_id = ?),
          ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?,
          ?, ?, ?
      `;
      const sipPromises = sipBatch.map(item => conn.query(preparedSql, [
          item.create_time, 
          item.correlation_id,
          item.source_ip, item.source_port, item.dest_ip, item.dest_port,
          item.method, item.reply_reason, item.ruri, item.from_user, item.to_user, item.sip_call_id,
          item.x_ba_trace_id, item.x_ba_call_id, item.raw_msg
      ]));
      await Promise.all(sipPromises);
    }

    // 3. Flush RTCP Batch THIRD
    if (rtcpBatch.length > 0) {
        const preparedSql = `
        INSERT INTO rtcp_report (
          create_time,
          correlation_ref_id,
          report_type, packet_loss, jitter, mos_score, raw_json
        )
        SELECT
          ?,
          (SELECT id FROM call_correlation WHERE correlation_id = ?),
          ?, ?, ?, ?, ?
      `;
      const rtcpPromises = rtcpBatch.map(item => conn.query(preparedSql, [
          item.create_time,
          item.correlation_id,
          item.report_type, item.packet_loss, item.jitter, item.mos_score, item.raw_json
      ]));
      await Promise.all(rtcpPromises);
    }
    
    // 4. Flush Registration Batch FOURTH
    if (registrationBatch.length > 0) {
        const preparedSql = `
        INSERT INTO sip_registration_data (
          create_time,
          correlation_ref_id,
          auth_user, expires, source_ip, source_port, raw_msg
        )
        SELECT
          ?,
          (SELECT id FROM call_correlation WHERE correlation_id = ?),
          ?, ?, ?, ?, ?
      `;
      const regPromises = registrationBatch.map(item => conn.query(preparedSql, [
          item.create_time,
          item.correlation_id,
          item.auth_user, item.expires, item.source_ip, item.source_port, item.raw_msg
      ]));
      await Promise.all(regPromises);
    }

    // 5. Commit the transaction
    await conn.commit();
    console.log(`[DB] Atomic flush successful: ${correlationBatch.length} corr, ${sipBatch.length} SIP, ${rtcpBatch.length} RTCP, ${registrationBatch.length} REG.`);

  } catch (e) {
    console.error('[DB] ATOMIC FLUSH FAILED:', e.message);
    if(e.stack) console.error(e.stack);
    if (conn) await conn.rollback();
    console.log('[DB] Transaction rolled back. Data from this batch was lost.');
  } finally {
    if (conn) conn.release();
  }
}


// --- Utility Functions ---

/**
 * Converts a JS Date object to a SQL DATETIME(3) string.
 * @param {Date} date
 * @returns {string}
 */
function toSqlDateTime(date) {
  //'YYYY-MM-DD HH:MM:SS.mmm'
  return date.toISOString().slice(0, 23).replace('T', ' ');
}

// --- Start the server ---
main();


