import express from "express";
import { createServer as createViteServer } from "vite";
import multer from "multer";
import path from "path";
import fs from "fs";
import { fileURLToPath } from "url";
import speakeasy from "speakeasy";
import QRCode from "qrcode";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const UPLOADS_DIR = path.join(process.cwd(), "uploads");
const METADATA_FILE = path.join(process.cwd(), "metadata.json");
const FOLDERS_FILE = path.join(process.cwd(), "folders.json");
const SECURITY_FILE = path.join(process.cwd(), "security.json");
const ACTIVITY_FILE = path.join(process.cwd(), "activity.json");

const STORAGE_QUOTA = 500 * 1024 * 1024; // 500MB Quota

// Ensure uploads directory exists
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

// Helper to log activities
const logActivity = (action: string, details: string) => {
  let activities = [];
  if (fs.existsSync(ACTIVITY_FILE)) {
    try {
      activities = JSON.parse(fs.readFileSync(ACTIVITY_FILE, "utf-8"));
    } catch {
      activities = [];
    }
  }
  
  activities.unshift({
    id: Date.now() + "-" + Math.random().toString(36).substr(2, 9),
    timestamp: new Date().toISOString(),
    action,
    details
  });

  // Keep only the last 100 activities
  activities = activities.slice(0, 100);
  fs.writeFileSync(ACTIVITY_FILE, JSON.stringify(activities, null, 2));
};

// Helper to read/write metadata (formerly shares)
const getMetadata = () => {
  if (!fs.existsSync(METADATA_FILE)) {
    // Migration from old shares.json if it exists
    const oldSharesFile = path.join(process.cwd(), "shares.json");
    if (fs.existsSync(oldSharesFile)) {
      try {
        const data = JSON.parse(fs.readFileSync(oldSharesFile, "utf-8"));
        fs.writeFileSync(METADATA_FILE, JSON.stringify(data, null, 2));
        fs.unlinkSync(oldSharesFile);
        return data;
      } catch { return {}; }
    }
    return {};
  }
  try {
    return JSON.parse(fs.readFileSync(METADATA_FILE, "utf-8"));
  } catch {
    return {};
  }
};

const saveMetadata = (metadata: any) => {
  fs.writeFileSync(METADATA_FILE, JSON.stringify(metadata, null, 2));
};

// Helper to read/write folders
const getFolders = () => {
  if (!fs.existsSync(FOLDERS_FILE)) return [];
  try {
    return JSON.parse(fs.readFileSync(FOLDERS_FILE, "utf-8"));
  } catch {
    return [];
  }
};

const saveFolders = (folders: any[]) => {
  fs.writeFileSync(FOLDERS_FILE, JSON.stringify(folders, null, 2));
};

// Helper to read/write security settings
const getSecurity = () => {
  if (!fs.existsSync(SECURITY_FILE)) return { twoFactorEnabled: false, secret: null };
  try {
    return JSON.parse(fs.readFileSync(SECURITY_FILE, "utf-8"));
  } catch {
    return { twoFactorEnabled: false, secret: null };
  }
};

const saveSecurity = (security: any) => {
  fs.writeFileSync(SECURITY_FILE, JSON.stringify(security, null, 2));
};

// Helper to calculate total storage used
const getTotalStorageUsed = () => {
  if (!fs.existsSync(UPLOADS_DIR)) return 0;
  const files = fs.readdirSync(UPLOADS_DIR);
  return files.reduce((total, filename) => {
    const stats = fs.statSync(path.join(UPLOADS_DIR, filename));
    return total + stats.size;
  }, 0);
};

// Simple in-memory session for 2FA verification (for demo purposes)
let isVerified = false;

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // 2FA Middleware
  const check2FA = (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const security = getSecurity();
    if (security.twoFactorEnabled && !isVerified) {
      return res.status(401).json({ error: "2FA_REQUIRED", message: "Two-factor authentication required" });
    }
    next();
  };

  // Configure multer for file uploads
  const storage = multer.diskStorage({
    destination: (req, file, cb) => {
      cb(null, UPLOADS_DIR);
    },
    filename: (req, file, cb) => {
      const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1e9);
      cb(null, uniqueSuffix + "-" + file.originalname);
    },
  });

  const upload = multer({ 
    storage,
    limits: { fileSize: 50 * 1024 * 1024 } // 50MB limit
  });

  app.use(express.json());

  // 2FA Endpoints
  app.get("/api/2fa/status", (req, res) => {
    const security = getSecurity();
    res.json({ 
      enabled: security.twoFactorEnabled,
      verified: isVerified || !security.twoFactorEnabled
    });
  });

  app.get("/api/2fa/setup", async (req, res) => {
    const secret = speakeasy.generateSecret({ name: "CloudVault" });
    const qrCodeUrl = await QRCode.toDataURL(secret.otpauth_url!);
    res.json({ secret: secret.base32, qrCode: qrCodeUrl });
  });

  app.post("/api/2fa/enable", (req, res) => {
    const { secret, token } = req.body;
    const verified = speakeasy.totp.verify({
      secret: secret,
      encoding: 'base32',
      token: token
    });

    if (verified) {
      saveSecurity({ twoFactorEnabled: true, secret: secret });
      isVerified = true;
      res.json({ message: "2FA enabled successfully" });
    } else {
      res.status(400).json({ error: "Invalid token" });
    }
  });

  app.post("/api/2fa/verify", (req, res) => {
    const { token } = req.body;
    const security = getSecurity();
    
    if (!security.twoFactorEnabled) {
      isVerified = true;
      return res.json({ message: "2FA not enabled" });
    }

    const verified = speakeasy.totp.verify({
      secret: security.secret,
      encoding: 'base32',
      token: token
    });

    if (verified) {
      isVerified = true;
      res.json({ message: "Verification successful" });
    } else {
      res.status(400).json({ error: "Invalid token" });
    }
  });

  app.post("/api/2fa/disable", (req, res) => {
    const { token } = req.body;
    const security = getSecurity();
    
    const verified = speakeasy.totp.verify({
      secret: security.secret,
      encoding: 'base32',
      token: token
    });

    if (verified) {
      saveSecurity({ twoFactorEnabled: false, secret: null });
      isVerified = false;
      res.json({ message: "2FA disabled successfully" });
    } else {
      res.status(400).json({ error: "Invalid token" });
    }
  });

  app.post("/api/2fa/logout", (req, res) => {
    isVerified = false;
    res.json({ message: "Logged out" });
  });

  // API Routes
  app.post("/api/upload", check2FA, (req, res) => {
    upload.single("file")(req, res, (err) => {
      if (err instanceof multer.MulterError) {
        if (err.code === "LIMIT_FILE_SIZE") {
          return res.status(400).json({ error: "File too large. Maximum size is 50MB." });
        }
        return res.status(400).json({ error: `Upload error: ${err.message}` });
      } else if (err) {
        return res.status(500).json({ error: "An unknown error occurred during upload." });
      }

      if (!req.file) {
        return res.status(400).json({ error: "No file selected for upload." });
      }

      // Check storage quota
      const currentUsed = getTotalStorageUsed();
      if (currentUsed + req.file.size > STORAGE_QUOTA) {
        // Delete the file that was just uploaded by multer
        fs.unlinkSync(req.file.path);
        return res.status(400).json({ error: "Storage quota exceeded. Please delete some files to free up space." });
      }

      const folderId = req.body.folderId || null;
      const metadata = getMetadata();
      metadata[req.file.filename] = {
        isPublic: false,
        folderId: folderId,
        type: req.file.mimetype
      };
      saveMetadata(metadata);

      res.json({
        message: "File uploaded successfully",
        file: {
          name: req.file.originalname,
          size: req.file.size,
          id: req.file.filename,
          type: req.file.mimetype,
          uploadedAt: new Date().toISOString(),
          folderId: folderId
        },
      });
      logActivity("UPLOAD", `Uploaded file: ${req.file.originalname}${folderId ? ' to folder' : ''}`);
    });
  });

  app.get("/api/files", check2FA, (req, res) => {
    try {
      const metadata = getMetadata();
      const files = fs.readdirSync(UPLOADS_DIR).map((filename) => {
        const stats = fs.statSync(path.join(UPLOADS_DIR, filename));
        // Remove the unique suffix from the filename for display
        const originalName = filename.split("-").slice(2).join("-") || filename;
        return {
          id: filename,
          name: originalName,
          size: stats.size,
          uploadedAt: stats.mtime.toISOString(),
          isPublic: metadata[filename]?.isPublic || false,
          folderId: metadata[filename]?.folderId || null,
          type: metadata[filename]?.type || null,
        };
      });
      res.json(files);
    } catch (error) {
      res.status(500).json({ error: "Failed to list files" });
    }
  });

  app.get("/api/folders", check2FA, (req, res) => {
    res.json(getFolders());
  });

  app.post("/api/folders", check2FA, (req, res) => {
    const { name, parentId } = req.body;
    if (!name) return res.status(400).json({ error: "Folder name is required" });
    
    const folders = getFolders();
    const newFolder = {
      id: Date.now() + "-" + Math.random().toString(36).substr(2, 9),
      name,
      parentId: parentId || null,
      createdAt: new Date().toISOString()
    };
    
    folders.push(newFolder);
    saveFolders(folders);
    logActivity("CREATE_FOLDER", `Created folder: ${name}`);
    res.json(newFolder);
  });

  app.delete("/api/folders/:id", check2FA, (req, res) => {
    const folderId = req.params.id;
    let folders = getFolders();
    const folder = folders.find(f => f.id === folderId);
    
    if (!folder) return res.status(404).json({ error: "Folder not found" });
    
    // Check if folder is empty (no subfolders or files)
    const subfolders = folders.filter(f => f.parentId === folderId);
    const metadata = getMetadata();
    const filesInFolder = Object.keys(metadata).filter(filename => metadata[filename].folderId === folderId);
    
    if (subfolders.length > 0 || filesInFolder.length > 0) {
      return res.status(400).json({ error: "Folder is not empty. Please delete contents first." });
    }
    
    folders = folders.filter(f => f.id !== folderId);
    saveFolders(folders);
    logActivity("DELETE_FOLDER", `Deleted folder: ${folder.name}`);
    res.json({ message: "Folder deleted successfully" });
  });

  app.post("/api/files/:id/share", check2FA, (req, res) => {
    const { isPublic } = req.body;
    const metadata = getMetadata();
    if (!metadata[req.params.id]) {
      metadata[req.params.id] = { isPublic: false, folderId: null };
    }
    metadata[req.params.id].isPublic = isPublic;
    saveMetadata(metadata);
    
    // Find original name for logging
    const filename = req.params.id;
    const originalName = filename.split("-").slice(2).join("-") || filename;
    logActivity("SHARE", `Changed visibility of ${originalName} to ${isPublic ? 'Public' : 'Private'}`);
    
    res.json({ message: "Sharing settings updated", isPublic });
  });

  app.get("/s/:id", (req, res) => {
    const metadata = getMetadata();
    const shareInfo = metadata[req.params.id];
    
    if (!shareInfo || !shareInfo.isPublic) {
      return res.status(403).send("This file is private or does not exist.");
    }

    const filePath = path.join(UPLOADS_DIR, req.params.id);
    if (fs.existsSync(filePath)) {
      res.download(filePath);
    } else {
      res.status(404).send("File not found on server.");
    }
  });

  app.delete("/api/files/:id", check2FA, (req, res) => {
    const filePath = path.join(UPLOADS_DIR, req.params.id);
    try {
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
        
        // Also clean up metadata info if it exists
        const metadata = getMetadata();
        if (metadata[req.params.id]) {
          delete metadata[req.params.id];
          saveMetadata(metadata);
        }

        res.json({ message: "File deleted successfully" });
        
        // Find original name for logging
        const filename = req.params.id;
        const originalName = filename.split("-").slice(2).join("-") || filename;
        logActivity("DELETE", `Deleted file: ${originalName}`);
      } else {
        res.status(404).json({ error: "File not found on server. It may have already been deleted." });
      }
    } catch (error) {
      console.error('Delete error:', error);
      res.status(500).json({ error: "Failed to delete file due to a server error." });
    }
  });

  app.post("/api/files/bulk-delete", check2FA, (req, res) => {
    const { ids } = req.body;
    if (!Array.isArray(ids)) return res.status(400).json({ error: "Invalid IDs" });

    const metadata = getMetadata();
    let deletedCount = 0;

    ids.forEach(id => {
      const filePath = path.join(UPLOADS_DIR, id);
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
        if (metadata[id]) delete metadata[id];
        deletedCount++;
      }
    });

    saveMetadata(metadata);
    logActivity("BULK_DELETE", `Deleted ${deletedCount} files`);
    res.json({ message: `Successfully deleted ${deletedCount} files` });
  });

  app.post("/api/files/bulk-move", check2FA, (req, res) => {
    const { ids, folderId } = req.body;
    if (!Array.isArray(ids)) return res.status(400).json({ error: "Invalid IDs" });

    const metadata = getMetadata();
    let movedCount = 0;

    ids.forEach(id => {
      if (metadata[id]) {
        metadata[id].folderId = folderId || null;
        movedCount++;
      } else {
        // If no metadata exists yet, create it
        metadata[id] = { isPublic: false, folderId: folderId || null };
        movedCount++;
      }
    });

    saveMetadata(metadata);
    logActivity("BULK_MOVE", `Moved ${movedCount} files to ${folderId ? 'folder' : 'root'}`);
    res.json({ message: `Successfully moved ${movedCount} files` });
  });

  app.get("/api/download/:id", check2FA, (req, res) => {
    const filePath = path.join(UPLOADS_DIR, req.params.id);
    if (fs.existsSync(filePath)) {
      const filename = req.params.id;
      const originalName = filename.split("-").slice(2).join("-") || filename;
      logActivity("DOWNLOAD", `Downloaded file: ${originalName}`);
      res.download(filePath);
    } else {
      res.status(404).json({ error: "File not found" });
    }
  });

  app.get("/api/preview/:id", check2FA, (req, res) => {
    const filePath = path.join(UPLOADS_DIR, req.params.id);
    if (fs.existsSync(filePath)) {
      res.sendFile(filePath);
    } else {
      res.status(404).json({ error: "File not found" });
    }
  });

  app.get("/api/activity", check2FA, (req, res) => {
    if (!fs.existsSync(ACTIVITY_FILE)) return res.json([]);
    try {
      const activities = JSON.parse(fs.readFileSync(ACTIVITY_FILE, "utf-8"));
      res.json(activities);
    } catch {
      res.json([]);
    }
  });

  app.get("/api/storage/status", check2FA, (req, res) => {
    res.json({
      used: getTotalStorageUsed(),
      total: STORAGE_QUOTA
    });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
