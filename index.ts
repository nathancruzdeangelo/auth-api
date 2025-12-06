import express, { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';

const app = express();
app.use(express.json());

interface User {
  id: number;
  username: string;
  password: string; // In production, hash this!
  email: string;
}

interface AuthRequest extends Request {
  user?: { id: number; username: string };
}

const users: User[] = [];
const tokens = new Map<string, { userId: number; expiresAt: number }>();
let nextUserId = 1;

// Simple token generation (use proper JWT library in production)
const generateToken = (): string => {
  return crypto.randomBytes(32).toString('hex');
};

// Auth middleware
const authenticate = (req: AuthRequest, res: Response, next: NextFunction) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }
  
  const token = authHeader.substring(7);
  const tokenData = tokens.get(token);
  
  if (!tokenData || tokenData.expiresAt < Date.now()) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
  
  const user = users.find(u => u.id === tokenData.userId);
  if (!user) {
    return res.status(401).json({ error: 'User not found' });
  }
  
  req.user = { id: user.id, username: user.username };
  next();
};

// Register
app.post('/api/auth/register', (req: Request, res: Response) => {
  const { username, password, email } = req.body;
  
  if (!username || !password || !email) {
    return res.status(400).json({ error: 'Username, password, and email required' });
  }
  
  if (users.find(u => u.username === username)) {
    return res.status(400).json({ error: 'Username already exists' });
  }
  
  const user: User = {
    id: nextUserId++,
    username,
    password, // Hash in production!
    email
  };
  
  users.push(user);
  
  res.status(201).json({
    id: user.id,
    username: user.username,
    email: user.email
  });
});

// Login
app.post('/api/auth/login', (req: Request, res: Response) => {
  const { username, password } = req.body;
  
  const user = users.find(u => u.username === username && u.password === password);
  
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  const token = generateToken();
  const expiresAt = Date.now() + (24 * 60 * 60 * 1000); // 24 hours
  
  tokens.set(token, { userId: user.id, expiresAt });
  
  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      email: user.email
    }
  });
});

// Get current user (protected)
app.get('/api/auth/me', authenticate, (req: AuthRequest, res: Response) => {
  const user = users.find(u => u.id === req.user?.id);
  res.json({
    id: user?.id,
    username: user?.username,
    email: user?.email
  });
});

// Logout
app.post('/api/auth/logout', authenticate, (req: Request, res: Response) => {
  const token = req.headers.authorization?.substring(7);
  if (token) {
    tokens.delete(token);
  }
  res.json({ message: 'Logged out successfully' });
});

const PORT = 3002;
app.listen(PORT, () => {
  console.log(`Auth API running on http://localhost:${PORT}`);
});
