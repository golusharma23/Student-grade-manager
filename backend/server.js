require('dotenv').config();
const crypto = require('crypto');
const path = require('path');
const express = require('express');
const cors = require('cors');
const mysql = require('mysql2/promise');

function pick(a, b) {
  return (a === undefined || a === null || a === '') ? b : a;
}

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));

const ROOT_DIR = path.join(__dirname, '..');
app.use(express.static(ROOT_DIR));

const pool = mysql.createPool({
  host: pick(process.env.DB_HOST, '127.0.0.1'),
  port: Number(pick(process.env.DB_PORT, 3306)),
  user: pick(process.env.DB_USER, 'root'),
  password: pick(process.env.DB_PASSWORD, ''),
  database: pick(process.env.DB_NAME, 'student_grade_manager'),
  allowPublicKeyRetrieval: true,
  waitForConnections: true,
  connectionLimit: 10
});

const ADMIN_USER = pick(process.env.ADMIN_USER, 'admin');
const ADMIN_PASS = pick(process.env.ADMIN_PASS, 'Admin@123');
const AUTH_SECRET = pick(process.env.AUTH_SECRET, 'student_grade_manager_super_secret_2026');
const SEM_ORDER = ['1st', '2nd', '3rd', '4th', '5th', '6th', '7th', '8th'];

function signToken(dataObj) {
  const exp = Date.now() + 1000 * 60 * 60 * 24 * 7;
  const payload = Buffer.from(JSON.stringify(Object.assign({}, dataObj, { exp: exp }))).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const parts = token.split('.');
  const payload = parts[0];
  const sig = parts[1];
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function getTokenFromReq(req) {
  const h = pick(req.headers.authorization, '');
  return h.startsWith('Bearer ') ? h.slice(7).trim() : '';
}

function requireAdmin(req, res, next) {
  const session = verifyToken(getTokenFromReq(req));
  if (!session || session.role !== 'admin') {
    return res.status(401).json({ ok: false, message: 'Admin authentication required.' });
  }
  req.adminUser = session.username;
  next();
}

function calcGrade(marks) {
  const m = Number(marks);
  if (m >= 90) return 'A+';
  if (m >= 80) return 'A';
  if (m >= 70) return 'B+';
  if (m >= 60) return 'C+';
  if (m >= 50) return 'C';
  if (m >= 35) return 'D';
  return 'F';
}

function calcGradePoint(marks) {
  const m = Number(marks);
  if (m >= 90) return 10;
  if (m >= 80) return 9;
  if (m >= 70) return 8;
  if (m >= 60) return 7;
  if (m >= 50) return 6;
  if (m >= 35) return 5;
  return 0;
}

function normalizeSemester(rawSem) {
  const s = String(pick(rawSem, '1st')).trim();
  const map = {
    '1': '1st', '1st': '1st', '2': '2nd', '2nd': '2nd', '3': '3rd', '3rd': '3rd', '4': '4th', '4th': '4th',
    '5': '5th', '5th': '5th', '6': '6th', '6th': '6th', '7': '7th', '7th': '7th', '8': '8th', '8th': '8th'
  };
  return pick(map[s.toLowerCase()], s);
}

async function writeAudit(connOrPool, actor, actionType, entityType, entityRef, details) {
  try {
    await connOrPool.query(
      'INSERT INTO audit_logs (actor, action_type, entity_type, entity_ref, details) VALUES (?, ?, ?, ?, ?)',
      [pick(actor, 'admin'), actionType, entityType, entityRef, details]
    );
  } catch {}
}

function resolveBatchCode(rawCode, folderMode) {
  const clean = String(pick(rawCode, '')).trim();
  if (!clean) return '';
  if (folderMode === 'start_year') {
    const match = clean.match(/^(\d{4})/);
    if (match) return match[1];
  }
  return clean;
}

async function getOrCreateBatch(conn, code, title, folderMode) {
  const resolved = resolveBatchCode(code, folderMode);
  if (!resolved) throw new Error('Year / Batch code is required.');
  const rows = (await conn.query('SELECT id, batch_code FROM batches WHERE LOWER(batch_code) = LOWER(?)', [resolved]))[0];
  if (rows.length) return { id: rows[0].id, code: rows[0].batch_code };
  const finalTitle = pick(String(pick(title, '')).trim(), `Year Folder ${resolved}`);
  const ins = (await conn.query('INSERT INTO batches (batch_code, title) VALUES (?, ?)', [resolved, finalTitle]))[0];
  return { id: ins.insertId, code: resolved };
}

async function getOrCreateBranch(conn, code, name) {
  const cleanCode = String(pick(code, '')).trim().toUpperCase();
  if (!cleanCode) throw new Error('Branch code is required.');
  const rows = (await conn.query('SELECT id FROM branches WHERE UPPER(branch_code) = ?', [cleanCode]))[0];
  if (rows.length) return rows[0].id;
  const finalName = pick(String(pick(name, '')).trim(), cleanCode);
  const ins = (await conn.query('INSERT INTO branches (branch_code, branch_name) VALUES (?, ?)', [cleanCode, finalName]))[0];
  return ins.insertId;
}

async function getOrCreateSection(conn, name) {
  const cleanName = String(pick(name, '')).trim().toUpperCase();
  if (!cleanName) throw new Error('Section name is required.');
  const rows = (await conn.query('SELECT id FROM sections WHERE UPPER(section_name) = ?', [cleanName]))[0];
  if (rows.length) return rows[0].id;
  const ins = (await conn.query('INSERT INTO sections (section_name) VALUES (?)', [cleanName]))[0];
  return ins.insertId;
}

function computeWeightedMetrics(items) {
  if (!items || !items.length) {
    return { average_marks: null, gpa: null, total_credits: 0, grade: 'N/A', has_backlog: false };
  }
  let totalCredits = 0;
  let weightedPoints = 0;
  let weightedMarks = 0;
  let hasBacklog = false;

  for (const it of items) {
    const cr = Number(it.credits) > 0 ? Number(it.credits) : 4;
    const mk = Number(it.marks);
    if (mk < 35) hasBacklog = true;
    totalCredits += cr;
    weightedPoints += calcGradePoint(mk) * cr;
    weightedMarks += mk * cr;
  }

  const avg = Number((weightedMarks / totalCredits).toFixed(2));
  const gpa = Number((weightedPoints / totalCredits).toFixed(2));
  return {
    average_marks: avg,
    gpa: gpa,
    total_credits: Number(totalCredits.toFixed(1)),
    grade: hasBacklog ? 'BACKLOG' : calcGrade(avg),
    has_backlog: hasBacklog
  };
}

function buildSemesterBreakdown(subs) {
  const grouped = new Map();
  for (const sem of SEM_ORDER) grouped.set(sem, []);
  for (const sub of subs) {
    const sem = normalizeSemester(sub.semester);
    if (!grouped.has(sem)) grouped.set(sem, []);
    grouped.get(sem).push(Object.assign({}, sub, { semester: sem }));
  }

  return Array.from(grouped.entries()).map((entry) => {
    const sem = entry[0];
    const items = entry[1];
    const metrics = computeWeightedMetrics(items);
    return {
      semester: sem,
      subjects: items,
      count: items.length,
      average_marks: metrics.average_marks,
      sgpa: metrics.gpa,
      total_credits: metrics.total_credits,
      grade: items.length ? metrics.grade : 'N/A',
      has_backlog: metrics.has_backlog
    };
  });
}let schemaReady = false;
async function ensureSchema() {
  if (schemaReady) return;
  const conn = await pool.getConnection();
  try {
    await conn.query(`CREATE TABLE IF NOT EXISTS batches (
      id INT AUTO_INCREMENT PRIMARY KEY,
      batch_code VARCHAR(64) NOT NULL UNIQUE,
      title VARCHAR(160) NOT NULL
    )`);
    await conn.query(`CREATE TABLE IF NOT EXISTS branches (
      id INT AUTO_INCREMENT PRIMARY KEY,
      branch_code VARCHAR(64) NOT NULL UNIQUE,
      branch_name VARCHAR(160) NOT NULL
    )`);
    await conn.query(`CREATE TABLE IF NOT EXISTS sections (
      id INT AUTO_INCREMENT PRIMARY KEY,
      section_name VARCHAR(64) NOT NULL UNIQUE
    )`);
    await conn.query(`CREATE TABLE IF NOT EXISTS students (
      id INT AUTO_INCREMENT PRIMARY KEY,
      roll_no VARCHAR(64) NOT NULL UNIQUE,
      full_name VARCHAR(160) NOT NULL,
      batch_id INT NOT NULL,
      branch_id INT NOT NULL,
      section_id INT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (batch_id) REFERENCES batches(id),
      FOREIGN KEY (branch_id) REFERENCES branches(id),
      FOREIGN KEY (section_id) REFERENCES sections(id)
    )`);
    await conn.query(`CREATE TABLE IF NOT EXISTS student_subjects (
      id INT AUTO_INCREMENT PRIMARY KEY,
      student_id INT NOT NULL,
      semester VARCHAR(32) NOT NULL,
      subject_name VARCHAR(160) NOT NULL,
      credits DECIMAL(4,1) NOT NULL DEFAULT 4.0,
      marks DECIMAL(5,2) NOT NULL,
      grade VARCHAR(16) NOT NULL,
      FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
    )`);
    await conn.query(`CREATE TABLE IF NOT EXISTS audit_logs (
      id INT AUTO_INCREMENT PRIMARY KEY,
      actor VARCHAR(80) NOT NULL,
      action_type VARCHAR(64) NOT NULL,
      entity_type VARCHAR(64) NOT NULL,
      entity_ref VARCHAR(120) NOT NULL,
      details TEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`);
    schemaReady = true;
  } finally {
    conn.release();
  }
}



async function getFullState() {
  await ensureSchema();
  const batches = (await pool.query('SELECT id, batch_code, title FROM batches ORDER BY batch_code ASC'))[0];
  const branches = (await pool.query('SELECT id, branch_code, branch_name FROM branches ORDER BY branch_code ASC'))[0];
  const sections = (await pool.query('SELECT id, section_name FROM sections ORDER BY section_name ASC'))[0];

  const students = (await pool.query(`
    SELECT
      st.id, st.roll_no, st.full_name, st.created_at,
      st.batch_id, b.batch_code, b.title AS batch_title,
      st.branch_id, br.branch_code, br.branch_name,
      st.section_id, s.section_name
    FROM students st
    JOIN batches b ON st.batch_id = b.id
    JOIN branches br ON st.branch_id = br.id
    JOIN sections s ON st.section_id = s.id
    ORDER BY st.roll_no ASC
  `))[0];

  const subjects = (await pool.query(
    'SELECT id, student_id, semester, subject_name, credits, marks, grade FROM student_subjects ORDER BY id ASC'
  ))[0];

  const auditLogs = (await pool.query(
    'SELECT id, actor, action_type, entity_type, entity_ref, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 50'
  ))[0];

  const subMap = new Map();
  for (const sub of subjects) {
    if (!subMap.has(sub.student_id)) subMap.set(sub.student_id, []);
    subMap.get(sub.student_id).push({
      id: sub.id,
      student_id: sub.student_id,
      semester: normalizeSemester(sub.semester),
      subject_name: sub.subject_name,
      credits: Number(pick(sub.credits, 4)),
      marks: Number(sub.marks),
      grade: sub.grade
    });
  }

  const formattedStudents = students.map((st) => {
    const subs = pick(subMap.get(st.id), []);
    const semesterBreakdown = buildSemesterBreakdown(subs);
    const activeSems = semesterBreakdown.filter((s) => s.count > 0);
    const overall = computeWeightedMetrics(subs);

    return Object.assign({}, st, {
      subjects: subs,
      semester_breakdown: semesterBreakdown,
      semesters_filled: activeSems.map((s) => s.semester),
      average_marks: overall.average_marks,
      cgpa: overall.gpa,
      total_credits: overall.total_credits,
      overall_grade: overall.grade,
      has_backlog: overall.has_backlog
    });
  });

  return { batches: batches, branches: branches, sections: sections, students: formattedStudents, auditLogs: auditLogs };
}

app.post('/api/auth/login', (req, res) => {
  const username = String(pick(req.body.username, '')).trim();
  const password = String(pick(req.body.password, ''));
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    const token = signToken({ role: 'admin', username: username });
    return res.json({ ok: true, token: token, admin: { username: username } });
  }
  return res.status(401).json({ ok: false, message: 'Invalid Admin username or password.' });
});

app.get('/api/state', requireAdmin, async (req, res) => {
  try {
    res.json({ ok: true, data: await getFullState() });
  } catch (err) {
    res.status(500).json({ ok: false, message: err.message });
  }
});

app.get('/api/students/roll/:rollNo', async (req, res) => {
  try {
    const target = String(pick(req.params.rollNo, '')).trim().toLowerCase();
    const full = await getFullState();
    const match = full.students.find((s) => s.roll_no.toLowerCase() === target);
    if (!match) {
      return res.status(404).json({ ok: false, message: `No student found with Roll No '${req.params.rollNo}'.` });
    }
    res.json({ ok: true, student: match });
  } catch (err) {
    res.status(500).json({ ok: false, message: err.message });
  }
});

app.post('/api/batches', requireAdmin, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const created = await getOrCreateBatch(conn, req.body.batch_code, req.body.title, 'exact');
    await writeAudit(conn, req.adminUser, 'CREATE_FOLDER', 'BATCH', created.code, `Created year folder ${created.code}`);
    res.json({ ok: true, data: await getFullState() });
  } catch (err) {
    res.status(400).json({ ok: false, message: err.message });
  } finally {
    conn.release();
  }
});

app.delete('/api/batches/:code', requireAdmin, async (req, res) => {
  const targetCode = decodeURIComponent(String(pick(req.params.code, ''))).trim();
  if (!targetCode) {
    return res.status(400).json({ ok: false, message: 'Folder code is required.' });
  }
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const rows = (await conn.query('SELECT id, batch_code FROM batches WHERE LOWER(batch_code) = LOWER(?)', [targetCode]))[0];
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ ok: false, message: `Folder '${targetCode}' not found.` });
    }
    const batchId = rows[0].id;
    const stuRows = (await conn.query('SELECT id FROM students WHERE batch_id = ?', [batchId]))[0];
    if (stuRows.length > 0) {
      const ids = stuRows.map((x) => x.id);
      await conn.query('DELETE FROM student_subjects WHERE student_id IN (?)', [ids]);
      await conn.query('DELETE FROM students WHERE batch_id = ?', [batchId]);
    }
    await conn.query('DELETE FROM batches WHERE id = ?', [batchId]);
    await writeAudit(
      conn,
      req.adminUser,
      'DELETE_FOLDER',
      'BATCH',
      rows[0].batch_code,
      `Deleted year folder ${rows[0].batch_code} (${stuRows.length} student record(s) removed)`
    );
    await conn.commit();
    res.json({ ok: true, deleted_students: stuRows.length, data: await getFullState() });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ ok: false, message: err.message });
  } finally {
    conn.release();
  }
});

app.post('/api/students', requireAdmin, async (req, res) => {
  const rollNo = String(pick(req.body.roll_no, '')).trim().toUpperCase();
  const fullName = String(pick(req.body.full_name, '')).trim();
  const rawBatch = String(pick(req.body.batch_code, '')).trim();
  const folderMode = String(pick(req.body.folder_mode, 'exact')).trim();
  const branchCode = String(pick(req.body.branch_code, '')).trim().toUpperCase();
  const sectionName = String(pick(req.body.section_name, '')).trim().toUpperCase();

  if (!rollNo || !fullName || !rawBatch || !branchCode || !sectionName) {
    return res.status(422).json({ ok: false, message: 'Roll No, Full Name, Batch/Year, Branch, and Section are required.' });
  }

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const existing = (await conn.query('SELECT id, roll_no, full_name FROM students WHERE LOWER(roll_no) = LOWER(?)', [rollNo]))[0];
    if (existing.length > 0) {
      await conn.rollback();
      return res.status(409).json({
        ok: false,
        message: `Roll No '${existing[0].roll_no}' already exists for ${existing[0].full_name}.`
      });
    }

    const batchObj = await getOrCreateBatch(conn, rawBatch, req.body.batch_title, folderMode);
    const branchId = await getOrCreateBranch(conn, branchCode, req.body.branch_name);
    const sectionId = await getOrCreateSection(conn, sectionName);

    const ins = (await conn.query(
      'INSERT INTO students (roll_no, full_name, batch_id, branch_id, section_id) VALUES (?, ?, ?, ?, ?)',
      [rollNo, fullName, batchObj.id, branchId, sectionId]
    ))[0];
    const studentId = ins.insertId;

    const subjectName = String(pick(req.body.subject_name, '')).trim();
    const semester = normalizeSemester(pick(req.body.semester, '1st'));
    const credits = Number(req.body.credits) > 0 ? Number(req.body.credits) : 4;

    if (subjectName && req.body.marks !== undefined && req.body.marks !== '') {
      const marks = Number(req.body.marks);
      if (Number.isNaN(marks) || marks < 0 || marks > 100) {
        await conn.rollback();
        return res.status(422).json({ ok: false, message: 'Marks must be between 0 and 100.' });
      }
      await conn.query(
        'INSERT INTO student_subjects (student_id, semester, subject_name, credits, marks, grade) VALUES (?, ?, ?, ?, ?, ?)',
        [studentId, semester, subjectName, credits, marks, calcGrade(marks)]
      );
    }

    await writeAudit(
      conn,
      req.adminUser,
      'ENROLL',
      'STUDENT',
      rollNo,
      `Enrolled ${fullName} (${rollNo}) in Folder ${batchObj.code} (${branchCode}/Sec ${sectionName})`
    );

    await conn.commit();
    res.json({ ok: true, student_id: studentId, folder_used: batchObj.code, data: await getFullState() });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ ok: false, message: err.message });
  } finally {
    conn.release();
  }
});

app.post('/api/students/bulk', requireAdmin, async (req, res) => {
  const rows = Array.isArray(req.body.students) ? req.body.students : [];
  const folderMode = String(pick(req.body.folder_mode, 'exact')).trim();
  if (!rows.length) {
    return res.status(422).json({ ok: false, message: 'No rows provided for bulk import.' });
  }

  const conn = await pool.getConnection();
  let added = 0;
  let skipped = 0;
  try {
    await conn.beginTransaction();
    for (const r of rows) {
      const rollNo = String(pick(r.roll_no, '')).trim().toUpperCase();
      const fullName = String(pick(r.full_name, '')).trim();
      const rawBatch = String(pick(r.batch_code, '')).trim();
      const branchCode = String(pick(r.branch_code, '')).trim().toUpperCase();
      const sectionName = String(pick(r.section_name, '')).trim().toUpperCase();

      if (!rollNo || !fullName || !rawBatch || !branchCode || !sectionName) {
        skipped++;
        continue;
      }

      const dup = (await conn.query('SELECT id FROM students WHERE LOWER(roll_no) = LOWER(?)', [rollNo]))[0];
      if (dup.length > 0) {
        skipped++;
        continue;
      }

      const batchObj = await getOrCreateBatch(conn, rawBatch, '', folderMode);
      const branchId = await getOrCreateBranch(conn, branchCode);
      const sectionId = await getOrCreateSection(conn, sectionName);

      const ins = (await conn.query(
        'INSERT INTO students (roll_no, full_name, batch_id, branch_id, section_id) VALUES (?, ?, ?, ?, ?)',
        [rollNo, fullName, batchObj.id, branchId, sectionId]
      ))[0];

      const subjectName = String(pick(r.subject_name, '')).trim();
      if (subjectName && r.marks !== undefined && r.marks !== '') {
        const marks = Number(r.marks);
        const credits = Number(r.credits) > 0 ? Number(r.credits) : 4;
        const sem = normalizeSemester(pick(r.semester, '1st'));
        if (!Number.isNaN(marks) && marks >= 0 && marks <= 100) {
          await conn.query(
            'INSERT INTO student_subjects (student_id, semester, subject_name, credits, marks, grade) VALUES (?, ?, ?, ?, ?, ?)',
            [ins.insertId, sem, subjectName, credits, marks, calcGrade(marks)]
          );
        }
      }
      added++;
    }

    await writeAudit(conn, req.adminUser, 'BULK_IMPORT', 'STUDENT', `${added} added`, `Bulk import: ${added} added, ${skipped} skipped.`);
    await conn.commit();
    res.json({ ok: true, added: added, skipped: skipped, data: await getFullState() });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ ok: false, message: err.message });
  } finally {
    conn.release();
  }
});

app.post('/api/students/:id/subjects', requireAdmin, async (req, res) => {
  const studentId = Number(req.params.id);
  const semester = normalizeSemester(pick(req.body.semester, '1st'));
  const subjectName = String(pick(req.body.subject_name, '')).trim();
  const marks = Number(req.body.marks);
  const credits = Number(req.body.credits) > 0 ? Number(req.body.credits) : 4;

  if (!studentId || !subjectName || Number.isNaN(marks) || marks < 0 || marks > 100) {
    return res.status(422).json({ ok: false, message: 'Valid Semester, Subject Name, Credits, and Marks (0-100) are required.' });
  }

  const conn = await pool.getConnection();
  try {
    const stRows = (await conn.query('SELECT roll_no FROM students WHERE id = ?', [studentId]))[0];
    const grade = calcGrade(marks);
    await conn.query(
      'INSERT INTO student_subjects (student_id, semester, subject_name, credits, marks, grade) VALUES (?, ?, ?, ?, ?, ?)',
      [studentId, semester, subjectName, credits, marks, grade]
    );
    await writeAudit(
      conn,
      req.adminUser,
      'ADD_MARKS',
      'SUBJECT',
      pick(stRows[0] && stRows[0].roll_no, String(studentId)),
      `Added ${subjectName} (${semester} Sem, ${credits} cr) = ${marks}/100`
    );
    res.json({ ok: true, data: await getFullState() });
  } catch (err) {
    res.status(500).json({ ok: false, message: err.message });
  } finally {
    conn.release();
  }
});app.use((err, req, res, next) => {
  if (err) {
    return res.status(err.status || 500).json({ ok: false, message: err.message || 'Internal Server Error' });
  }
  next();
});


const PORT = Number(pick(process.env.PORT, 3000));
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});




