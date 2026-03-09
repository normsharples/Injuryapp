import express from 'express';
import session from 'express-session';
import bcrypt from 'bcryptjs';
import { nanoid } from 'nanoid';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const dbPath = path.join(__dirname, 'data.json');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: 'injury-tracker-local-secret', resave: false, saveUninitialized: false }));
app.use(express.static(path.join(__dirname, 'public')));

function loadDB() {
  if (!fs.existsSync(dbPath)) {
    const hash = bcrypt.hashSync('admin123', 10);
    const seed = {
      users: [{ id: nanoid(), name: 'Admin', email: 'admin@local', passwordHash: hash, role: 'admin' }],
      clubs: [], players: [], matches: [], injuries: []
    };
    fs.writeFileSync(dbPath, JSON.stringify(seed, null, 2));
  }
  const db = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
  db.users ||= [];
  db.clubs ||= [];
  db.players ||= [];
  db.matches ||= [];
  db.injuries ||= [];
  db.treatments ||= [];
  db.intakes ||= [];
  db.medicalEvents ||= [];
  db.inventory ||= [];
  db.contacts ||= [];
  db.rehabPlans ||= [];
  db.seasons ||= [];
  db.clubs = db.clubs.map(c => ({ clubIndicator: '', deletedAt: '', ...c }));
  db.users = db.users.map(u => ({ deletedAt: '', profilePhoto: '', ...u }));
  return db;
}
function saveDB(db) { fs.writeFileSync(dbPath, JSON.stringify(db, null, 2)); }
function auth(req, res, next) { if (!req.session.user) return res.status(401).json({ error: 'Unauthenticated' }); next(); }
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.session.user) return res.status(401).json({ error: 'Unauthenticated' });
    if (!roles.includes(req.session.user.role)) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}
function getUserFromDB(db, req) {
  return db.users.find(u => u.id === req.session.user?.id);
}
function getAllowedClubIds(db, req) {
  const u = getUserFromDB(db, req);
  if (!u) return [];
  if (!['coach','trainer','club_admin'].includes(u.role)) return null; // null = unrestricted for other roles
  return Array.isArray(u.assignedClubIds) ? u.assignedClubIds : [];
}
function canAccessClub(db, req, clubId) {
  const allowed = getAllowedClubIds(db, req);
  if (allowed === null) return true;
  return allowed.includes(clubId);
}
function requireClubAccess(clubIdGetter) {
  return (req, res, next) => {
    const db = loadDB();
    const clubId = clubIdGetter(req, db);
    if (!clubId) return next();
    const club = db.clubs.find(c => c.id === clubId);
    if (!club || club.deletedAt) return res.status(404).json({ error: 'Club not found' });
    if (!canAccessClub(db, req, clubId)) return res.status(403).json({ error: 'Club access denied' });
    next();
  };
}

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  const db = loadDB();
  const user = db.users.find(u => u.email === email && !u.deletedAt);
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) return res.status(401).json({ error: 'Invalid login' });

  // Auto-link legacy player users missing playerId when there is a safe single match.
  if (user.role === 'player' && !user.playerId) {
    const byName = db.players.filter(p => String(p.name || '').trim().toLowerCase() === String(user.name || '').trim().toLowerCase());
    const localPart = String(user.email || '').split('@')[0].trim().toLowerCase();
    const byLocalPart = db.players.filter(p => String(p.name || '').trim().toLowerCase() === localPart);
    const byAssignedClub = db.players.filter(p => (user.assignedClubIds || []).includes(p.clubId));

    let match = null;
    const unique = arr => (arr.length === 1 ? arr[0] : null);
    match = unique(byName) || unique(byLocalPart) || unique(byAssignedClub);

    if (match) {
      user.playerId = match.id;
      saveDB(db);
    }
  }

  req.session.user = { id: user.id, name: user.name, role: user.role, email: user.email, assignedClubIds: user.assignedClubIds || [], playerId: user.playerId || '', profilePhoto: user.profilePhoto || '' };
  res.json({ ok: true, user: req.session.user });
});
app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/api/me', (req, res) => res.json({ user: req.session.user || null }));

app.patch('/api/me', auth, (req, res) => {
  const db = loadDB();
  const user = db.users.find(u => u.id === req.session.user.id && !u.deletedAt);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const name = String(req.body.name || '').trim();
  const profilePhoto = req.body.profilePhoto !== undefined ? String(req.body.profilePhoto || '') : user.profilePhoto;
  if (!name) return res.status(400).json({ error: 'Name is required' });
  user.name = name;
  user.profilePhoto = profilePhoto;
  saveDB(db);
  req.session.user.name = user.name;
  req.session.user.profilePhoto = user.profilePhoto || '';
  res.json({ ok: true, user: { id: user.id, name: user.name, email: user.email, role: user.role, profilePhoto: user.profilePhoto || '' } });
});

app.post('/api/me/password', auth, (req, res) => {
  const db = loadDB();
  const user = db.users.find(u => u.id === req.session.user.id && !u.deletedAt);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const currentPassword = String(req.body.currentPassword || '');
  const newPassword = String(req.body.newPassword || '').trim();
  if (!bcrypt.compareSync(currentPassword, user.passwordHash)) return res.status(400).json({ error: 'Current password is incorrect' });
  if (newPassword.length < 6) return res.status(400).json({ error: 'New password must be at least 6 characters' });
  user.passwordHash = bcrypt.hashSync(newPassword, 10);
  saveDB(db);
  res.json({ ok: true });
});

app.get('/api/all', auth, (req, res) => {
  const db = loadDB();
  const activeClubs = db.clubs.filter(c => !c.deletedAt);
  const activeClubIds = new Set(activeClubs.map(c => c.id));

  // Player role: self-only scope
  const sessionUser = getUserFromDB(db, req);
  if (sessionUser?.role === 'player') {
    const playerId = sessionUser.playerId;
    const player = db.players.find(p => p.id === playerId);
    if (!player) return res.json({ clubs: [], players: [], matches: [], injuries: [], treatments: [], intakes: [], medicalEvents: [], inventory: [], contacts: [], rehabPlans: [] });
    const clubs = activeClubs.filter(c => c.id === player.clubId);
    const matches = db.matches.filter(m => m.clubId === player.clubId && activeClubIds.has(m.clubId));
    const matchIds = new Set(matches.map(m => m.id));
    const injuries = db.injuries.filter(i => i.playerId === playerId && i.clubId === player.clubId && (i.matchId ? matchIds.has(i.matchId) : true));
    const injuryIds = new Set(injuries.map(i => i.id));
    const treatments = db.treatments.filter(t => t.playerId === playerId && injuryIds.has(t.injuryId));
    const medicalEvents = db.medicalEvents.filter(e => e.playerId === playerId || (e.clubId === player.clubId && e.eventType === 'Player Update'));
    const rehabPlans = db.rehabPlans.filter(r => r.playerId === playerId);
    return res.json({ clubs, players: [player], matches: [], injuries, treatments, intakes: [], medicalEvents, inventory: [], contacts: [], rehabPlans });
  }

  const allowed = getAllowedClubIds(db, req);
  if (allowed === null) {
    const players = db.players.filter(p => activeClubIds.has(p.clubId));
    const playerIds = new Set(players.map(p=>p.id));
    const matches = db.matches.filter(m => activeClubIds.has(m.clubId));
    const injuryIds = new Set(db.injuries.filter(i => activeClubIds.has(i.clubId) && playerIds.has(i.playerId)).map(i=>i.id));
    return res.json({ clubs: activeClubs, players, matches, injuries: db.injuries.filter(i => activeClubIds.has(i.clubId) && playerIds.has(i.playerId)), treatments: db.treatments.filter(t => activeClubIds.has(t.clubId) && injuryIds.has(t.injuryId)), intakes: db.intakes.filter(i => activeClubIds.has(i.clubId)), medicalEvents: db.medicalEvents.filter(e => activeClubIds.has(e.clubId)), inventory: db.inventory.filter(i => activeClubIds.has(i.clubId)), contacts: db.contacts.filter(c => activeClubIds.has(c.clubId)), rehabPlans: db.rehabPlans.filter(r => playerIds.has(r.playerId)) });
  }
  const clubs = activeClubs.filter(c => allowed.includes(c.id));
  const players = db.players.filter(p => allowed.includes(p.clubId) && activeClubIds.has(p.clubId));
  const playerIds = new Set(players.map(p => p.id));
  const matches = db.matches.filter(m => allowed.includes(m.clubId) && activeClubIds.has(m.clubId));
  const matchIds = new Set(matches.map(m => m.id));
  const injuries = db.injuries.filter(i => allowed.includes(i.clubId) && playerIds.has(i.playerId) && (i.matchId ? matchIds.has(i.matchId) : true));
  const injuryIds = new Set(injuries.map(i => i.id));
  const treatments = db.treatments.filter(t => allowed.includes(t.clubId) && injuryIds.has(t.injuryId));
  const intakes = db.intakes.filter(i => allowed.includes(i.clubId));
  const medicalEvents = db.medicalEvents.filter(e => allowed.includes(e.clubId));
  const inventory = db.inventory.filter(i => allowed.includes(i.clubId));
  const contacts = db.contacts.filter(c => allowed.includes(c.clubId));
  const playerIdsSet = new Set(players.map(p => p.id));
  const rehabPlans = db.rehabPlans.filter(r => playerIdsSet.has(r.playerId));
  return res.json({ clubs, players, matches, injuries, treatments, intakes, medicalEvents, inventory, contacts, rehabPlans });
});

app.post('/api/clubs', auth, requireRole('admin','staff','club_admin'), (req, res) => {
  const db = loadDB();
  const name = String(req.body.name || '').trim();
  if (!name) return res.status(400).json({ error: 'Club name is required' });
  const clubIndicator = String(req.body.clubIndicator || '').trim();
  if (clubIndicator && db.clubs.some(c => String(c.clubIndicator || '').toLowerCase() === clubIndicator.toLowerCase())) {
    return res.status(400).json({ error: 'Club indicator already exists' });
  }
  const club = {
    id: nanoid(),
    name,
    clubIndicator,
    contactEmail: req.body.contactEmail || '',
    packageTier: req.body.packageTier || 'Bronze',
    monthlyFee: Number(req.body.monthlyFee || 0),
    nextBillingDate: req.body.nextBillingDate || '',
    paymentStatus: 'Current',
    lastPaymentDate: ''
  };
  db.clubs.push(club); saveDB(db); res.json(club);
});

app.patch('/api/clubs/:id', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess((req) => req.params.id), (req, res) => {
  const db = loadDB();
  const club = db.clubs.find(c => c.id === req.params.id);
  if (!club) return res.status(404).json({ error: 'Club not found' });
  const nextIndicator = req.body.clubIndicator ?? club.clubIndicator;
  if (nextIndicator && db.clubs.some(c => c.id !== club.id && String(c.clubIndicator || '').toLowerCase() === String(nextIndicator).toLowerCase())) {
    return res.status(400).json({ error: 'Club indicator already exists' });
  }
  Object.assign(club, {
    name: req.body.name ?? club.name,
    clubIndicator: nextIndicator,
    contactEmail: req.body.contactEmail ?? club.contactEmail,
    packageTier: req.body.packageTier ?? club.packageTier,
    monthlyFee: req.body.monthlyFee !== undefined ? Number(req.body.monthlyFee) : club.monthlyFee,
    nextBillingDate: req.body.nextBillingDate ?? club.nextBillingDate
  });
  saveDB(db);
  res.json(club);
});

app.post('/api/clubs/:id/payment', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess((req) => req.params.id), (req, res) => {
  const db = loadDB();
  const club = db.clubs.find(c => c.id === req.params.id);
  if (!club) return res.status(404).json({ error: 'Club not found' });
  club.lastPaymentDate = req.body.paymentDate || new Date().toISOString().slice(0,10);
  club.paymentStatus = 'Current';
  if (club.nextBillingDate) {
    const d = new Date(club.nextBillingDate);
    d.setMonth(d.getMonth() + 1);
    club.nextBillingDate = d.toISOString().slice(0,10);
  }
  saveDB(db);
  res.json(club);
});

app.delete('/api/clubs/:id', auth, requireRole('admin'), (req, res) => {
  const db = loadDB();
  const club = db.clubs.find(c => c.id === req.params.id);
  if (!club) return res.status(404).json({ error: 'Club not found' });
  club.deletedAt = new Date().toISOString();
  saveDB(db);
  res.json({ ok: true, deletedAt: club.deletedAt });
});

app.post('/api/clubs/:id/restore', auth, requireRole('admin'), (req, res) => {
  const db = loadDB();
  const club = db.clubs.find(c => c.id === req.params.id);
  if (!club) return res.status(404).json({ error: 'Club not found' });
  club.deletedAt = '';
  saveDB(db);
  res.json({ ok: true });
});
app.post('/api/players', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  const p = {
    id: nanoid(),
    name: req.body.name,
    number: req.body.number || '',
    position: req.body.position || '',
    clubId: req.body.clubId,
    dob: req.body.dob || '',
    allergies: req.body.allergies || '',
    medications: req.body.medications || '',
    emergencyName: req.body.emergencyName || '',
    emergencyPhone: req.body.emergencyPhone || '',
    weight: req.body.weight || '',
    physicalExpiry: req.body.physicalExpiry || '',
    insuranceProvider: req.body.insuranceProvider || '',
    insurancePolicy: req.body.insurancePolicy || ''
  };
  db.players.push(p);

  // Optional: create linked player login at profile creation time
  const loginEmail = (req.body.loginEmail || '').trim().toLowerCase();
  const loginPassword = req.body.loginPassword || '';
  let createdUser = null;
  if (loginEmail && loginPassword) {
    if (db.users.some(u => u.email.toLowerCase() === loginEmail)) {
      return res.status(400).json({ error: 'Login email already exists' });
    }
    const u = {
      id: nanoid(),
      name: p.name,
      email: loginEmail,
      role: 'player',
      assignedClubIds: [],
      playerId: p.id,
      passwordHash: bcrypt.hashSync(loginPassword, 10)
    };
    db.users.push(u);
    createdUser = { id: u.id, email: u.email, role: u.role, playerId: u.playerId };
  }

  saveDB(db);
  res.json({ player: p, user: createdUser });
});

app.patch('/api/players/:id', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess((req, db) => db.players.find(x => x.id === req.params.id)?.clubId), (req, res) => {
  const db = loadDB();
  const row = db.players.find(x => x.id === req.params.id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  Object.assign(row, req.body);
  saveDB(db);
  res.json(row);
});
app.post('/api/matches', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  const m = { id: nanoid(), clubId: req.body.clubId, opponent: req.body.opponent, date: req.body.date, venue: req.body.venue };
  db.matches.push(m); saveDB(db); res.json(m);
});
app.post('/api/injuries', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  if (!req.body.clubId || !req.body.playerId || !String(req.body.bodyPart || '').trim() || !String(req.body.injuryType || '').trim()) {
    return res.status(400).json({ error: 'clubId, playerId, bodyPart and injuryType are required' });
  }
  const now = new Date().toISOString();
  const i = {
    id: nanoid(),
    clubId: req.body.clubId,
    playerId: req.body.playerId,
    matchId: req.body.matchId,
    bodyPart: req.body.bodyPart,
    injuryType: req.body.injuryType,
    severity: Number(req.body.severity || 1),
    minute: req.body.minute || '',
    mechanism: req.body.mechanism || '',
    description: req.body.description || '',
    photoUrl: req.body.photoUrl || '',
    attachmentUrl: req.body.attachmentUrl || '',
    treatment: req.body.treatment || '',
    status: req.body.status || 'Open',
    restrictions: req.body.restrictions || '',
    rehabNotes: req.body.rehabNotes || '',
    expectedReturn: req.body.expectedReturn || '',
    followUpDate: req.body.followUpDate || '',
    clearedDate: req.body.clearedDate || '',
    createdAt: now,
    createdBy: req.session.user?.name || 'System',
    updatedAt: now,
    updatedBy: req.session.user?.name || 'System'
  };
  db.injuries.push(i); saveDB(db); res.json(i);
});

app.patch('/api/injuries/:id', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess((req, db) => db.injuries.find(x => x.id === req.params.id)?.clubId), (req, res) => {
  const db = loadDB();
  const row = db.injuries.find(x => x.id === req.params.id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  Object.assign(row, req.body);
  if (row.status === 'Cleared' && !row.clearedDate) row.clearedDate = new Date().toISOString().slice(0,10);
  row.updatedAt = new Date().toISOString();
  row.updatedBy = req.session.user?.name || 'System';
  saveDB(db);
  res.json(row);
});

app.post('/api/treatments', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  if (!req.body.injuryId || !req.body.playerId || !req.body.clubId || !String(req.body.treatmentType || '').trim()) {
    return res.status(400).json({ error: 'injuryId, playerId, clubId and treatmentType are required' });
  }
  const t = {
    id: nanoid(),
    injuryId: req.body.injuryId,
    playerId: req.body.playerId,
    clubId: req.body.clubId,
    date: req.body.date || new Date().toISOString().slice(0,10),
    treatmentType: req.body.treatmentType || '',
    notes: req.body.notes || '',
    clinician: req.session.user.name,
    createdAt: new Date().toISOString(),
    createdBy: req.session.user?.name || 'System'
  };
  db.treatments.push(t);
  saveDB(db);
  res.json(t);
});

app.post('/api/intakes', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  const it = {
    id: nanoid(),
    clubId: req.body.clubId,
    playerName: req.body.playerName || '',
    parentName: req.body.parentName || '',
    parentPhone: req.body.parentPhone || '',
    medicalHistory: req.body.medicalHistory || '',
    medications: req.body.medications || '',
    allergies: req.body.allergies || '',
    consent: !!req.body.consent,
    createdAt: new Date().toISOString()
  };
  db.intakes.push(it);
  saveDB(db);
  res.json(it);
});

app.post('/api/events', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  const ev = {
    id: nanoid(),
    clubId: req.body.clubId,
    playerId: req.body.playerId || '',
    eventType: req.body.eventType || 'Referral',
    title: req.body.title || '',
    notes: req.body.notes || '',
    eventDate: req.body.eventDate || new Date().toISOString().slice(0,10),
    createdAt: new Date().toISOString()
  };
  db.medicalEvents.push(ev);
  saveDB(db);
  res.json(ev);
});

app.post('/api/inventory', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  const row = {
    id: nanoid(),
    clubId: req.body.clubId,
    item: req.body.item || '',
    qty: Number(req.body.qty || 0),
    unit: req.body.unit || '',
    notes: req.body.notes || '',
    createdAt: new Date().toISOString()
  };
  db.inventory.push(row);
  saveDB(db);
  res.json(row);
});

app.post('/api/contacts', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess(req => req.body.clubId), (req, res) => {
  const db = loadDB();
  const row = {
    id: nanoid(),
    clubId: req.body.clubId || '',
    name: req.body.name || '',
    type: req.body.type || 'Doctor',
    phone: req.body.phone || '',
    email: req.body.email || '',
    notes: req.body.notes || ''
  };
  db.contacts.push(row);
  saveDB(db);
  res.json(row);
});

app.get('/api/coach/club/:clubId', auth, (req, res) => {
  const db = loadDB();
  const clubId = req.params.clubId;
  const club = db.clubs.find(c => c.id === clubId);
  if (!club || club.deletedAt) return res.status(404).json({ error: 'Club not found' });
  if (!canAccessClub(db, req, clubId)) return res.status(403).json({ error: 'Club access denied' });
  const players = db.players.filter(p => p.clubId === clubId).map(p => ({
    id: p.id,
    name: p.name,
    number: p.number,
    emergencyName: p.emergencyName || '',
    emergencyPhone: p.emergencyPhone || ''
  }));
  const latestByPlayer = {};
  db.injuries.filter(i => i.clubId === clubId).forEach(i => {
    const prev = latestByPlayer[i.playerId];
    if (!prev || new Date(i.createdAt) > new Date(prev.createdAt)) latestByPlayer[i.playerId] = i;
  });
  res.json(players.map(p => ({
    ...p,
    status: latestByPlayer[p.id]?.status || 'Available',
    injuryType: latestByPlayer[p.id]?.injuryType || '',
    restrictions: latestByPlayer[p.id]?.restrictions || '',
    lastUpdatedAt: latestByPlayer[p.id]?.updatedAt || latestByPlayer[p.id]?.createdAt || ''
  })));
});

app.post('/api/rehab-plans', auth, requireRole('admin','staff','club_admin','coach','trainer','physio'), requireClubAccess((req, db) => db.players.find(p => p.id === req.body.playerId)?.clubId), (req, res) => {
  const db = loadDB();
  const player = db.players.find(p => p.id === req.body.playerId);
  if (!player) return res.status(404).json({ error: 'Player not found' });

  const tasks = Array.isArray(req.body.tasks)
    ? req.body.tasks
        .filter(Boolean)
        .map(t => {
          if (typeof t === 'string') {
            return { id: nanoid(), exercise: t, dose: '', frequency: '', progressionRule: '', attachmentUrl: '', painScore: '', notes: '', completed: false, completedAt: '' };
          }
          return {
            id: nanoid(),
            exercise: t.exercise || t.text || '',
            dose: t.dose || '',
            frequency: t.frequency || '',
            progressionRule: t.progressionRule || '',
            attachmentUrl: t.attachmentUrl || '',
            painScore: t.painScore || '',
            notes: t.notes || '',
            completed: !!t.completed,
            completedAt: t.completed ? (t.completedAt || new Date().toISOString()) : ''
          };
        })
    : [];

  const plan = {
    id: nanoid(),
    playerId: player.id,
    clubId: player.clubId,
    title: req.body.title || 'Rehab Plan',
    goal: req.body.goal || '',
    template: req.body.template || '',
    tasks,
    createdBy: req.session.user.name,
    createdAt: new Date().toISOString()
  };
  db.rehabPlans.push(plan);
  saveDB(db);
  res.json(plan);
});

app.patch('/api/rehab-plans/:planId/tasks/:taskId', auth, (req, res) => {
  const db = loadDB();
  const plan = db.rehabPlans.find(r => r.id === req.params.planId);
  if (!plan) return res.status(404).json({ error: 'Plan not found' });
  if (!canAccessClub(db, req, plan.clubId) && req.session.user.role !== 'player') return res.status(403).json({ error: 'Club access denied' });
  const sessionUser = getUserFromDB(db, req);
  if (sessionUser?.role === 'player' && sessionUser.playerId !== plan.playerId) return res.status(403).json({ error: 'Forbidden' });
  const task = plan.tasks.find(t => t.id === req.params.taskId);
  if (!task) return res.status(404).json({ error: 'Task not found' });

  const completionDate = req.body.completionDate || new Date().toISOString();
  if (req.body.completed !== undefined) {
    task.completed = !!req.body.completed;
    task.completedAt = task.completed ? completionDate : '';
  }

  const hasCompletionLog = req.body.completionComment !== undefined || req.body.completed === true || req.body.painScore !== undefined;
  if (hasCompletionLog && (req.body.completed === true || task.completed)) {
    task.completionLogs ||= [];
    task.completionLogs.push({
      at: completionDate,
      by: req.session.user?.name || 'Unknown',
      role: req.session.user?.role || '',
      comment: req.body.completionComment || '',
      painScore: req.body.painScore ?? ''
    });
    task.completed = true;
    task.completedAt = completionDate;
  }

  if (req.body.painScore !== undefined) task.painScore = req.body.painScore;
  if (req.body.notes !== undefined) task.notes = req.body.notes;
  if (req.body.progressionRule !== undefined) task.progressionRule = req.body.progressionRule;
  if (req.body.attachmentUrl !== undefined) task.attachmentUrl = req.body.attachmentUrl;
  saveDB(db);
  res.json(plan);
});

app.post('/api/users', auth, (req, res) => {
  if (!['admin','club_admin'].includes(req.session.user.role)) return res.status(403).json({ error: 'Admin only' });
  const db = loadDB();
  const { name, email, password, role, assignedClubIds, playerId } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Missing fields' });
  if (db.users.some(u => u.email === email && !u.deletedAt)) return res.status(400).json({ error: 'Email exists' });
  const allowedRole = ['admin','club_admin','staff','coach','trainer','physio','player'].includes(role) ? role : 'staff';
  const clubs = Array.isArray(assignedClubIds) ? assignedClubIds : [];
  const creator = db.users.find(u => u.id === req.session.user.id);
  const scopeClubIds = new Set(Array.isArray(creator?.assignedClubIds) ? creator.assignedClubIds : []);
  if (req.session.user.role === 'club_admin' && allowedRole === 'admin') return res.status(403).json({ error: 'club_admin cannot create admin users' });
  const filteredClubs = req.session.user.role === 'club_admin' ? clubs.filter(id => scopeClubIds.has(id)) : clubs;
  const u = { id: nanoid(), name, email, role: allowedRole, assignedClubIds: ['coach','trainer','club_admin','player'].includes(allowedRole) ? filteredClubs : [], playerId: allowedRole === 'player' ? (playerId || '') : '', passwordHash: bcrypt.hashSync(password, 10), deletedAt: '' };
  db.users.push(u);
  saveDB(db);
  res.json({ id: u.id, name: u.name, email: u.email, role: u.role, assignedClubIds: u.assignedClubIds, playerId: u.playerId || '' });
});

app.patch('/api/users/:id', auth, (req, res) => {
  if (!['admin','club_admin'].includes(req.session.user.role)) return res.status(403).json({ error: 'Admin only' });
  const db = loadDB();
  const user = db.users.find(u => u.id === req.params.id && !u.deletedAt);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const editor = db.users.find(u => u.id === req.session.user.id);
  const editorScope = new Set(Array.isArray(editor?.assignedClubIds) ? editor.assignedClubIds : []);

  if (typeof req.body.role === 'string') {
    const allowed = ['admin','club_admin','staff','coach','trainer','physio','player'];
    if (!allowed.includes(req.body.role)) return res.status(400).json({ error: 'Invalid role' });
    if (req.session.user.role === 'club_admin' && ['admin','club_admin'].includes(req.body.role)) return res.status(403).json({ error: 'club_admin cannot elevate privileged roles' });
    user.role = req.body.role;
  }

  if (Array.isArray(req.body.assignedClubIds)) {
    user.assignedClubIds = req.session.user.role === 'club_admin' ? req.body.assignedClubIds.filter(id => editorScope.has(id)) : req.body.assignedClubIds;
  }
  if (typeof req.body.playerId === 'string') user.playerId = req.body.playerId;

  if (!['coach','trainer','club_admin','player'].includes(user.role)) user.assignedClubIds = [];
  if (user.role !== 'player') user.playerId = '';

  saveDB(db);
  res.json({ id: user.id, name: user.name, email: user.email, role: user.role, assignedClubIds: user.assignedClubIds || [], playerId: user.playerId || '' });
});

app.get('/api/users', auth, (req, res) => {
  if (!['admin','club_admin'].includes(req.session.user.role)) return res.status(403).json({ error: 'Admin only' });
  const db = loadDB();
  const includeDeleted = String(req.query.includeDeleted || '') === '1';
  let users = db.users.filter(u => includeDeleted || !u.deletedAt);
  if (req.session.user.role === 'club_admin') {
    const editor = db.users.find(u => u.id === req.session.user.id);
    const scope = new Set(Array.isArray(editor?.assignedClubIds) ? editor.assignedClubIds : []);
    users = users.filter(u => (u.assignedClubIds || []).some(id => scope.has(id)) || u.id === req.session.user.id);
  }
  res.json(users.map(u => ({ id: u.id, name: u.name, email: u.email, role: u.role, assignedClubIds: u.assignedClubIds || [], playerId: u.playerId || '', deletedAt: u.deletedAt || '' })));
});

app.delete('/api/users/:id', auth, (req, res) => {
  if (!['admin','club_admin'].includes(req.session.user.role)) return res.status(403).json({ error: 'Admin only' });
  const db = loadDB();
  const target = db.users.find(u => u.id === req.params.id);
  if (!target) return res.status(404).json({ error: 'Not found' });
  if (target.id === req.session.user.id) return res.status(400).json({ error: 'Cannot delete your own account' });
  if (req.session.user.role === 'club_admin' && ['admin','club_admin'].includes(target.role)) return res.status(403).json({ error: 'Forbidden' });
  target.deletedAt = new Date().toISOString();
  saveDB(db);
  res.json({ ok: true, deletedAt: target.deletedAt });
});

app.post('/api/users/:id/restore', auth, (req, res) => {
  if (req.session.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const db = loadDB();
  const user = db.users.find(u => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  user.deletedAt = '';
  saveDB(db);
  res.json({ ok: true });
});

app.post('/api/users/:id/reset-password', auth, (req, res) => {
  if (!['admin','club_admin'].includes(req.session.user.role)) return res.status(403).json({ error: 'Admin only' });
  const db = loadDB();
  const user = db.users.find(u => u.id === req.params.id && !u.deletedAt);
  if (!user) return res.status(404).json({ error: 'Not found' });
  if (req.session.user.role === 'club_admin' && ['admin','club_admin'].includes(user.role)) return res.status(403).json({ error: 'Forbidden' });
  const newPassword = (req.body.newPassword || '').trim();
  if (newPassword.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
  user.passwordHash = bcrypt.hashSync(newPassword, 10);
  saveDB(db);
  res.json({ ok: true });
});

app.post('/api/player/injuries/:id/update', auth, requireRole('player'), (req, res) => {
  const db = loadDB();
  const user = getUserFromDB(db, req);
  if (!user?.playerId) return res.status(403).json({ error: 'Player profile not linked' });
  const injury = db.injuries.find(i => i.id === req.params.id && i.playerId === user.playerId);
  if (!injury) return res.status(404).json({ error: 'Injury not found' });

  const updateText = req.body.updateText || '';
  const certificateUrl = req.body.certificateUrl || '';
  const worse = !!req.body.worse;

  const stamp = new Date().toISOString();
  injury.playerUpdates ||= [];
  injury.playerUpdates.push({ at: stamp, updateText, certificateUrl, worse });
  if (worse) injury.status = 'Modified';

  db.medicalEvents.push({
    id: nanoid(),
    clubId: injury.clubId,
    playerId: injury.playerId,
    eventType: 'Player Update',
    title: worse ? 'Player reported worsening symptoms' : 'Player injury update',
    notes: `${updateText}${certificateUrl ? ` | Certificate: ${certificateUrl}` : ''}`,
    eventDate: stamp.slice(0,10),
    createdAt: stamp
  });

  saveDB(db);
  res.json({ ok: true, injury });
});

app.post('/api/player/comments', auth, requireRole('player'), (req, res) => {
  const db = loadDB();
  const user = getUserFromDB(db, req);
  if (!user?.playerId) return res.status(403).json({ error: 'Player profile not linked' });
  const { targetType, targetId, text } = req.body;
  if (!targetType || !targetId || !text) return res.status(400).json({ error: 'Missing fields' });

  const player = db.players.find(p => p.id === user.playerId);
  if (!player) return res.status(404).json({ error: 'Player not found' });

  // verify ownership/scope
  if (targetType === 'treatment') {
    const t = db.treatments.find(x => x.id === targetId && x.playerId === user.playerId);
    if (!t) return res.status(404).json({ error: 'Treatment not found' });
    t.playerComments ||= [];
    t.playerComments.push({ at: new Date().toISOString(), text });
  } else if (targetType === 'rehabPlan') {
    const r = db.rehabPlans.find(x => x.id === targetId && x.playerId === user.playerId);
    if (!r) return res.status(404).json({ error: 'Rehab plan not found' });
    r.playerComments ||= [];
    r.playerComments.push({ at: new Date().toISOString(), text });
  } else {
    return res.status(400).json({ error: 'Invalid targetType' });
  }

  db.medicalEvents.push({
    id: nanoid(),
    clubId: player.clubId,
    playerId: player.id,
    eventType: 'Player Comment',
    title: `Player comment on ${targetType}`,
    notes: text,
    eventDate: new Date().toISOString().slice(0,10),
    createdAt: new Date().toISOString()
  });

  saveDB(db);
  res.json({ ok: true });
});

app.get('/api/admin/deleted-clubs', auth, requireRole('admin','club_admin'), (req, res) => {
  const db = loadDB();
  let clubs = db.clubs.filter(c => !!c.deletedAt);
  if (req.session.user.role === 'club_admin') {
    const me = db.users.find(u => u.id === req.session.user.id);
    const scope = new Set(me?.assignedClubIds || []);
    clubs = clubs.filter(c => scope.has(c.id));
  }
  res.json(clubs.map(c => ({ id: c.id, name: c.name, clubIndicator: c.clubIndicator || '', deletedAt: c.deletedAt || '' })));
});

app.get('/api/admin/backup', auth, requireRole('admin'), (req, res) => {
  const db = loadDB();
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="injury-tracker-backup-${new Date().toISOString().slice(0,10)}.json"`);
  res.send(JSON.stringify(db, null, 2));
});

app.get('/api/admin/seasons', auth, requireRole('admin','club_admin'), (req, res) => {
  const db = loadDB();
  res.json((db.seasons || []).slice().reverse());
});

app.post('/api/admin/season/archive', auth, requireRole('admin'), (req, res) => {
  const db = loadDB();
  const seasonName = String(req.body.seasonName || '').trim() || `Season ${new Date().getFullYear()}`;
  const snapshot = {
    id: nanoid(),
    seasonName,
    archivedAt: new Date().toISOString(),
    summary: {
      clubs: db.clubs.filter(c => !c.deletedAt).length,
      players: db.players.length,
      matches: db.matches.length,
      injuries: db.injuries.length,
      treatments: db.treatments.length,
      rehabPlans: db.rehabPlans.length,
      medicalEvents: db.medicalEvents.length
    },
    data: {
      matches: db.matches,
      injuries: db.injuries,
      treatments: db.treatments,
      rehabPlans: db.rehabPlans,
      medicalEvents: db.medicalEvents,
      intakes: db.intakes
    }
  };
  db.seasons ||= [];
  db.seasons.push(snapshot);
  saveDB(db);
  res.json({ ok: true, snapshot });
});

app.post('/api/admin/season/rollover', auth, requireRole('admin'), (req, res) => {
  const db = loadDB();
  const seasonName = String(req.body.seasonName || '').trim() || `Season ${new Date().getFullYear()}`;
  const snapshot = {
    id: nanoid(),
    seasonName,
    archivedAt: new Date().toISOString(),
    summary: {
      clubs: db.clubs.filter(c => !c.deletedAt).length,
      players: db.players.length,
      matches: db.matches.length,
      injuries: db.injuries.length,
      treatments: db.treatments.length,
      rehabPlans: db.rehabPlans.length,
      medicalEvents: db.medicalEvents.length
    },
    data: {
      matches: db.matches,
      injuries: db.injuries,
      treatments: db.treatments,
      rehabPlans: db.rehabPlans,
      medicalEvents: db.medicalEvents,
      intakes: db.intakes
    }
  };
  db.seasons ||= [];
  db.seasons.push(snapshot);

  db.matches = [];
  db.injuries = [];
  db.treatments = [];
  db.rehabPlans = [];
  db.medicalEvents = [];
  db.intakes = [];

  saveDB(db);
  res.json({ ok: true, snapshot, message: 'Rollover complete. Clubs, players and users retained.' });
});

app.post('/api/admin/restore-preview', auth, requireRole('admin'), (req, res) => {
  const payload = req.body;
  if (!payload || typeof payload !== 'object') return res.status(400).json({ error: 'Invalid backup payload' });
  const required = ['users','clubs','players','matches','injuries','treatments','intakes','medicalEvents','inventory','contacts','rehabPlans'];
  for (const key of required) if (!Array.isArray(payload[key])) return res.status(400).json({ error: `Missing array: ${key}` });
  const db = loadDB();
  const counts = keys => Object.fromEntries(keys.map(k => [k, (payload[k] || []).length]));
  const keys = required;
  const current = Object.fromEntries(keys.map(k => [k, (db[k] || []).length]));
  const incoming = Object.fromEntries(keys.map(k => [k, (payload[k] || []).length]));
  const delta = Object.fromEntries(keys.map(k => [k, incoming[k] - current[k]]));
  res.json({ ok: true, current, incoming, delta });
});

app.post('/api/admin/restore', auth, requireRole('admin'), (req, res) => {
  const payload = req.body;
  if (!payload || typeof payload !== 'object') return res.status(400).json({ error: 'Invalid backup payload' });
  const required = ['users','clubs','players','matches','injuries','treatments','intakes','medicalEvents','inventory','contacts','rehabPlans'];
  for (const key of required) if (!Array.isArray(payload[key])) return res.status(400).json({ error: `Missing array: ${key}` });
  payload.seasons ||= [];
  saveDB(payload);
  res.json({ ok: true });
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

const port = Number(process.env.PORT || 8095);
app.listen(port, () => console.log(`Injury tracker running on http://localhost:${port}`));
