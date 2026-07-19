const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'fallback_secret';

// --- IN-MEMORY DATA STORAGE ---
const users = []; // { id, username, password, role }
const tasks = []; // { id, title, description, status, priority, assignedTo, createdBy }

// Seed an Admin account automatically
(async () => {
  const hashedPassword = await bcrypt.hash('admin123', 10);
  users.push({ id: '1', username: 'admin', password: hashedPassword, role: 'Admin' });
})();

// --- MIDDLEWARE ---
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(0).json({ error: 'Access token missing' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
};

const authorizeRole = (role) => {
  return (req, res, next) => {
    if (req.user.role !== role) return res.status(403).json({ error: 'Unauthorized role privileges' });
    next();
  };
};

// --- AUTHENTICATION ROUTES ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password, role } = req.body;
    if (users.find(u => u.username === username)) return res.status(400).json({ error: 'Username taken' });

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = {
      id: Date.now().toString(),
      username,
      password: hashedPassword,
      role: role === 'Admin' ? 'Admin' : 'User'
    };
    users.push(newUser);
    res.status(201).json({ message: 'User registered successfully' });
  } catch {
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);
  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(400).json({ error: 'Invalid credentials' });
  }
  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '2h' });
  res.json({ token, user: { username: user.username, role: user.role } });
});

app.get('/api/users', authenticateToken, (req, res) => {
  res.json(users.map(u => ({ username: u.username, role: u.role })));
});

// --- TASK CRUD ROUTES ---
app.get('/api/tasks', authenticateToken, (req, res) => {
  res.json(tasks);
});

app.post('/api/tasks', authenticateToken, (req, res) => {
  const { title, description, priority, assignedTo } = req.body;
  const newTask = {
    id: Date.now().toString(),
    title,
    description,
    status: 'Pending',
    priority: priority || 'Medium',
    assignedTo: assignedTo || req.user.username,
    createdBy: req.user.username
  };
  tasks.push(newTask);
  res.status(201).json(newTask);
});

app.put('/api/tasks/:id', authenticateToken, (req, res) => {
  const task = tasks.find(t => t.id === req.params.id);
  if (!task) return res.status(404).json({ error: 'Task not found' });

  // Regular Users can only update tasks assigned to them, Admins can update anything
  if (req.user.role !== 'Admin' && task.assignedTo !== req.user.username) {
    return res.status(403).json({ error: 'Permission denied' });
  }

  const { title, description, status, priority, assignedTo } = req.body;
  if (title) task.title = title;
  if (description) task.description = description;
  if (status) task.status = status;
  if (priority) task.priority = priority;
  if (assignedTo && req.user.role === 'Admin') task.assignedTo = assignedTo;

  res.json(task);
});

app.delete('/api/tasks/:id', authenticateToken, authorizeRole('Admin'), (req, res) => {
  const index = tasks.findIndex(t => t.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: 'Task not found' });
  tasks.splice(index, 1);
  res.json({ message: 'Task deleted successfully' });
});

server = app.listen(PORT, () => console.log(`Task System serving on port ${PORT}`));