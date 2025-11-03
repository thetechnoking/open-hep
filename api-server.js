/*
 * HEP Call Flow API Server
 *
 * V16 (This version):
 * - Fixes the /api/agents endpoint.
 * - The query now explicitly filters out NULL values,
 * so the "Registrations" dropdown will no longer
 * show blank entries.
 */

const express = require('express');
const path = require('path');
const mysql = require('mysql2/promise');

// --- Configuration ---
const API_PORT = 9080;

const DB_CONFIG = {
  host: '127.0.0.1',
  user: 'homer',
  password: 'homer123',
  database: 'hep',
  connectionLimit: 10,
  waitForConnections: true,
  queueLimit: 0,
  namedPlaceholders: true,
};

// --- Globals ---
let dbPool;
const app = express();
app.use(express.json());

// --- Main Application ---

/**
 * Main application start function.
 */
async function main() {
  // 1. Connect to Database
  try {
    dbPool = mysql.createPool(DB_CONFIG);
    await dbPool.query('SELECT 1');
    console.log(`[DB] API Server successfully connected to MariaDB pool.`);
  } catch (e) {
    console.error('[DB] FATAL: API Server failed to connect to MariaDB:', e.message);
    process.exit(1);
  }

  // 2. Define API Endpoints

  // --- UI Endpoint ---

  /**
   * GET /
   * Serves the main HTML viewer page.
   */
  app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'call-flow-viewer.html'));
  });

  app.get('/call-flow-nodes.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'call-flow-nodes.html'));
  });

  // --- [FIXED] Agent List Endpoint ---

  /**
   * GET /api/agents
   * Provides a unique list of all registered `auth_user` names.
   */
  app.get('/api/agents', async (req, res) => {
    try {
      // [V16 FIX] Added "WHERE auth_user IS NOT NULL"
      const sql = `
        SELECT DISTINCT auth_user 
        FROM sip_registration_data 
        WHERE auth_user IS NOT NULL
        ORDER BY auth_user;
      `;
      const [rows] = await dbPool.query(sql);
      // Return a simple array of strings, e.g., ["1001", "1002", "1003"]
      res.json(rows.map(row => row.auth_user));
    } catch (e) {
      console.error(`[API /api/agents] Error: ${e.message}`);
      res.status(500).json({ error: 'Failed to fetch agent list', details: e.message });
    }
  });


  // --- Node Configuration Endpoints ---

  /**
   * GET /api/nodes
   * Provides a list of all configured known_nodes.
   */
  app.get('/api/nodes', async (req, res) => {
    try {
      const sql = `
        SELECT id, ip_address, type, name
        FROM known_nodes
        ORDER BY ip_address;
      `;
      const [rows] = await dbPool.query(sql);
      res.json(rows);
    } catch (e) {
      console.error(`[API /api/nodes] Error: ${e.message}`);
      res.status(500).json({ error: 'Failed to fetch node list', details: e.message });
    }
  });

  /**
   * POST /api/nodes
   * Creates a new known_node.
   */
  app.post('/api/nodes', async (req, res) => {
    try {
      const { ip_address, type, name } = req.body;
      if (!ip_address || !type || !name) {
        return res.status(400).json({ error: 'ip_address, type, and name are required' });
      }
      if (type !== 'internal' && type !== 'external') {
          return res.status(400).json({ error: 'type must be either "internal" or "external"' });
      }

      const sql = `
        INSERT INTO known_nodes (ip_address, type, name)
        VALUES (:ip_address, :type, :name);
      `;
      const [result] = await dbPool.query(sql, { ip_address, type, name });

      res.status(201).json({ id: result.insertId, ip_address, type, name });

    } catch (e) {
      if (e.code === 'ER_DUP_ENTRY') {
          return res.status(409).json({ error: 'IP address already exists', details: e.message });
      }
      console.error(`[API /api/nodes] Error: ${e.message}`);
      res.status(500).json({ error: 'Failed to create node', details: e.message });
    }
  });

  /**
   * PUT /api/nodes/:id
   * Updates an existing known_node.
   */
  app.put('/api/nodes/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { ip_address, type, name } = req.body;

        if (!ip_address || !type || !name) {
            return res.status(400).json({ error: 'ip_address, type, and name are required' });
        }
        if (type !== 'internal' && type !== 'external') {
            return res.status(400).json({ error: 'type must be either "internal" or "external"' });
        }

        const sql = `
            UPDATE known_nodes
            SET ip_address = :ip_address, type = :type, name = :name
            WHERE id = :id;
        `;
        const [result] = await dbPool.query(sql, { ip_address, type, name, id });

        if (result.affectedRows === 0) {
            return res.status(404).json({ error: 'Node not found' });
        }

        res.json({ id: parseInt(id, 10), ip_address, type, name });

    } catch (e) {
        if (e.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: 'IP address already exists', details: e.message });
        }
        console.error(`[API /api/nodes/:id] Error: ${e.message}`);
        res.status(500).json({ error: 'Failed to update node', details: e.message });
    }
  });


  /**
   * DELETE /api/nodes/:id
   * Deletes a known_node.
   */
  app.delete('/api/nodes/:id', async (req, res) => {
    try {
        const { id } = req.params;

        const sql = `DELETE FROM known_nodes WHERE id = :id;`;
        const [result] = await dbPool.query(sql, { id });

        if (result.affectedRows === 0) {
            return res.status(404).json({ error: 'Node not found' });
        }

        res.status(204).send();

    } catch (e) {
        console.error(`[API /api/nodes/:id] Error: ${e.message}`);
        res.status(500).json({ error: 'Failed to delete node', details: e.message });
    }
  });


  // --- KPI Dashboard Endpoint ---

  /**
   * GET /api/kpis
   * Provides aggregate KPI data for the monitoring dashboard.
   */
  app.get('/api/kpis', async (req, res) => {
    try {
      const { start, end } = req.query;
      if (!start || !end) {
        return res.status(400).json({ error: 'start and end query parameters are required' });
      }

      const queryParams = {
        start: new Date(start).toISOString().slice(0, 19).replace('T', ' '),
        end: new Date(end).toISOString().slice(0, 19).replace('T', ' '),
      };

      // 1. Get all INVITEs with node classifications
        const invitesSql = `
            SELECT
                s.id,
                s.correlation_ref_id,
                src_node.type as source_type,
                dest_node.type as dest_type,
                EXISTS (
                    SELECT 1 FROM sip_capture_data s_ok
                    WHERE s_ok.correlation_ref_id = s.correlation_ref_id AND s_ok.method = 'R-200'
                ) as is_successful
            FROM sip_capture_data s
            LEFT JOIN known_nodes src_node ON s.source_ip = src_node.ip_address
            LEFT JOIN known_nodes dest_node ON s.dest_ip = dest_node.ip_address
            WHERE s.method = 'INVITE'
            AND s.create_time BETWEEN :start AND :end
        `;
        const [invites] = await dbPool.query(invitesSql, queryParams);

        let total = 0, inbound = 0, outbound = 0, internal = 0;
        let successTotal = 0, successInbound = 0, successOutbound = 0, successInternal = 0;

        for (const invite of invites) {
            total++;
            const successful = invite.is_successful;
            if (successful) successTotal++;

            const src = invite.source_type;
            const dest = invite.dest_type;

            if (src === 'external' && dest === 'internal') {
                inbound++;
                if (successful) successInbound++;
            } else if (src === 'internal' && dest === 'external') {
                outbound++;
                if (successful) successOutbound++;
            } else if (src === 'internal' && dest === 'internal') {
                internal++;
                if (successful) successInternal++;
            }
        }

      // 2. Get Failure Breakdown (this remains the same)
      const failureSql = `
        SELECT
          s_reply.method,
          COUNT(s_reply.id) as count
        FROM sip_capture_data s_invite
        JOIN sip_capture_data s_reply
          ON s_invite.correlation_ref_id = s_reply.correlation_ref_id
        WHERE
          s_invite.method = 'INVITE'
          AND s_invite.create_time BETWEEN :start AND :end
          AND s_reply.method LIKE 'R-%'
          AND s_reply.method NOT IN ('R-100', 'R-180', 'R-183', 'R-200')
        GROUP BY s_reply.method
        ORDER BY count DESC
      `;
      const [failureBreakdown] = await dbPool.query(failureSql, queryParams);

      // 3. Calculate totals
      const durationInSeconds = (new Date(end) - new Date(start)) / 1000;
      const invitesPerSecond = (total / durationInSeconds).toFixed(2);

      res.json({
        totalInvites: total,
        inbound,
        outbound,
        internal,
        successfulCalls: successTotal,
        successInbound,
        successOutbound,
        successInternal,
        failedCalls: total - successTotal,
        failInbound: inbound - successInbound,
        failOutbound: outbound - successOutbound,
        failInternal: internal - successInternal,
        invitesPerSecond,
        failureBreakdown,
      });

    } catch (e) {
      console.error(`[API /api/kpis] Error: ${e.message}`);
      res.status(500).json({ error: 'Failed to fetch KPIs', details: e.message });
    }
  });


  // --- Call Search / Flow Endpoints ---

  /**
   * GET /api/calls
   * Paginated search for calls.
   * V14: Fixes callStatus filter bug.
   */
  app.get('/api/calls', async (req, res) => {
    try {
      const { 
        start, end, page = 1, limit = 10,
        fromNumber, toNumber, traceId, callId,
        callStatus, callType
      } = req.query;

      if (!start || !end) {
        return res.status(400).json({ error: 'start and end query parameters are required' });
      }

      const pageNum = parseInt(page, 10);
      const limitNum = parseInt(limit, 10);
      const offset = (pageNum - 1) * limitNum;

      let queryParams = {
        start: new Date(start).toISOString().slice(0, 19).replace('T', ' '),
        end: new Date(end).toISOString().slice(0, 19).replace('T', ' '),
        limit: limitNum,
        offset: offset
      };
      
      let baseJoinTables = `
        FROM sip_capture_data s
        JOIN call_correlation c ON s.correlation_ref_id = c.id
        LEFT JOIN known_nodes src_node ON s.source_ip = src_node.ip_address
        LEFT JOIN known_nodes dest_node ON s.dest_ip = dest_node.ip_address
      `;
      
      let dataJoinTables = `
        ${baseJoinTables}
        LEFT JOIN rtcp_report r ON r.correlation_ref_id = c.id
      `;

      let whereClauses = [
        's.create_time BETWEEN :start AND :end',
        "s.method = 'INVITE'"
      ];
      
      // Dynamically add search conditions
      if (fromNumber) {
        whereClauses.push(`s.from_user = :fromNumber`);
        queryParams.fromNumber = fromNumber;
      }
      if (toNumber) {
        whereClauses.push(`s.to_user = :toNumber`);
        queryParams.toNumber = toNumber;
      }
      if (traceId) {
        whereClauses.push(`s.x_ba_trace_id = :traceId`);
        queryParams.traceId = traceId;
      }
      if (callId) {
        whereClauses.push(`s.x_ba_call_id = :callId`);
        queryParams.callId = callId;
      }

      // Add Call Status Filter
      if (callStatus && callStatus !== 'all') {
        if (callStatus === 'success') {
          whereClauses.push(`EXISTS (
            SELECT 1 FROM sip_capture_data s_ok
            WHERE s_ok.correlation_ref_id = c.id AND s_ok.method = 'R-200'
          )`);
        } else if (callStatus === 'failure') {
          whereClauses.push(`EXISTS (
            SELECT 1 FROM sip_capture_data s_fail
            WHERE s_fail.correlation_ref_id = c.id
              AND s_fail.method LIKE 'R-%'
              AND s_fail.method NOT IN ('R-100', 'R-180', 'R-183', 'R-200')
          )`);
        } else {
          whereClauses.push(`EXISTS (
            SELECT 1 FROM sip_capture_data s_code
            WHERE s_code.correlation_ref_id = c.id AND s_code.method = :callStatus
          )`);
          queryParams.callStatus = callStatus;
        }
      }

      if (callType && callType !== 'all') {
        if (callType === 'inbound') {
            whereClauses.push(`src_node.type = 'external' AND dest_node.type = 'internal'`);
        } else if (callType === 'outbound') {
            whereClauses.push(`src_node.type = 'internal' AND dest_node.type = 'external'`);
        } else if (callType === 'internal') {
            whereClauses.push(`src_node.type = 'internal' AND dest_node.type = 'internal'`);
        }
      }

      const whereSql = 'WHERE ' + whereClauses.join(' AND ');

      const countQuery = `
        SELECT COUNT(DISTINCT s.id) as total
        ${baseJoinTables}
        ${whereSql}
      `;

      const dataQuery = `
        SELECT
          c.correlation_id,
          s.create_time as first_seen,
          s.from_user,
          s.to_user,
          s.ruri,
          AVG(r.mos_score) as avg_mos
        ${dataJoinTables}
        ${whereSql}
        GROUP BY c.id, s.id, c.correlation_id, s.create_time, s.from_user, s.to_user, s.ruri
        ORDER BY s.create_time DESC
        LIMIT :limit OFFSET :offset
      `;
      
      const [countResult] = await dbPool.query(countQuery, queryParams);
      const totalCalls = countResult[0].total;
      const totalPages = Math.ceil(totalCalls / limitNum);

      const [calls] = await dbPool.query(dataQuery, queryParams);

      res.json({
        calls,
        page: pageNum,
        limit: limitNum,
        totalPages,
        totalCalls,
      });

    } catch (e) {
      console.error(`[API /api/calls] Error: ${e.message}`);
      res.status(500).json({ error: 'Failed to search calls', details: e.message });
    }
  });


  /**
   * GET /api/history/:extension
   * Gets all registration history for a specific user extension.
   * This will be used by our new Registration Search tab.
   */
  app.get('/api/history/:extension', async (req, res) => {
    try {
      const { extension } = req.params;

      const sql = `
        SELECT
          r.id,
          r.create_time,
          r.auth_user,
          r.expires,
          r.source_ip,
          r.source_port,
          r.raw_msg
        FROM sip_registration_data r
        WHERE r.auth_user = :extension
        ORDER BY r.create_time DESC
        LIMIT 100;
      `;

      const [rows] = await dbPool.query(sql, { extension });
      res.json(rows);

    } catch (e) {
      console.error(`[API /api/history] Error: ${e.message}`);
      res.status(500).json({ error: 'Failed to fetch registration history', details: e.message });
    }
  });


  /**
   * GET /api/flow/:correlation_id
   * Gets the complete event flow (SIP + RTCP) for a call.
   */
  app.get('/api/flow/:correlation_id', async (req, res) => {
    try {
      const { correlation_id } = req.params;

      const [corrRows] = await dbPool.query(
        'SELECT id FROM call_correlation WHERE correlation_id = :correlation_id',
        { correlation_id }
      );

      if (corrRows.length === 0) {
        return res.status(404).json({ error: 'Call-ID not found' });
      }
      const correlation_ref_id = corrRows[0].id;

      const sql = `
        (
          SELECT
            'SIP' as event_type,
            create_time,
            method,
            reply_reason,
            ruri,
            sip_call_id,
            source_ip,
            source_port,
            dest_ip,
            dest_port,
            raw_msg as payload,
            NULL as report_type,
            NULL as packet_loss,
            NULL as jitter,
            NULL as mos_score,
            NULL as raw_json
          FROM sip_capture_data
          WHERE correlation_ref_id = :correlation_ref_id
        )
        UNION ALL
        (
          SELECT
            'RTCP' as event_type,
            create_time,
            NULL as method,
            NULL as reply_reason,
            NULL as ruri,
            NULL as sip_call_id,
            NULL as source_ip,
            NULL as source_port,
            NULL as dest_ip,
            NULL as dest_port,
            NULL as payload,
            report_type,
            packet_loss,
            jitter,
            mos_score,
            raw_json
          FROM rtcp_report
          WHERE correlation_ref_id = :correlation_ref_id
        )
        ORDER BY create_time, event_type;
      `;

      const [flow] = await dbPool.query(sql, { correlation_ref_id });
      
      res.json({
        correlation_id,
        correlation_ref_id,
        event_count: flow.length,
        flow,
      });

    } catch (e) {
      console.error(`[API /api/flow] Error: ${e.message}`);
      res.status(500).json({ error: 'Failed to fetch call flow', details: e.message });
    }
  });

  // 3. Start API Server
  app.listen(API_PORT, () => {
    console.log(`[API] Server listening on http://127.0.0.1:${API_PORT}`);
  });
}

// --- Start the server ---
main();
