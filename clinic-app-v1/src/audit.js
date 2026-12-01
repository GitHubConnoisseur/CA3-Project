const db = require('./db');

// Store an event with an actor snapshot so the audit trail remains useful after account deletion.
function logAudit(actor, action, targetType, targetId, details) {
  const identity = actor || { id: null, username: 'unknown', full_name: 'Unknown user', role: 'unknown' };
  db.prepare(`
    INSERT INTO audit_logs
      (actor_id, actor_username, actor_name, actor_role, action, target_type, target_id, details)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    identity.id || null,
    identity.username || 'unknown',
    identity.full_name || 'Unknown user',
    identity.role || 'unknown',
    action,
    targetType,
    targetId === null || targetId === undefined ? null : String(targetId),
    details,
  );
}

module.exports = logAudit;
