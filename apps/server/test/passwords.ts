import type { Pool } from 'pg';

/** Changes a password and nothing else. The app never does: its resets end the sessions too. */
export async function setPassword(
  pool: Pool,
  userId: string,
  hash: string,
  mustChange: boolean,
): Promise<void> {
  const { rowCount } = await pool.query(
    'UPDATE users SET password_hash = $2, must_change_password = $3 WHERE id = $1',
    [userId, hash, mustChange],
  );
  if (rowCount !== 1) throw new Error('no such user');
}
