const db = require("../config/db");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const sendEmail = require("../utils/sendEmail");

// ================= REGISTER =================
exports.register = async (req, res) => {
  try {
    const { name, email, password, method } = req.body;

    if (!name || !email || !password) return res.status(400).json({ error: "All fields required" });

    db.query("SELECT * FROM users WHERE email = ?", [email], async (err, results) => {
      if (err) return res.status(500).json({ error: "DB Check Error" });
      if (results.length > 0) return res.status(400).json({ error: "Email already registered" });

      const hashed = await bcrypt.hash(password, 10);
      
      // --- START CONDITIONAL LOGIC ---
      let token = null;
      let otp = null;
      
      if (method === "link") {
        token = crypto.randomBytes(32).toString("hex");
      } else {
        otp = Math.floor(100000 + Math.random() * 900000).toString();
      }
      // --- END CONDITIONAL LOGIC ---

      const sql = `INSERT INTO users (name, email, password, verification_token, token_expiry, otp_code, otp_expiry) 
                   VALUES (?, ?, ?, ?, 
                   ${token ? 'DATE_ADD(NOW(), INTERVAL 10 MINUTE)' : 'NULL'}, 
                   ?, 
                   ${otp ? 'DATE_ADD(NOW(), INTERVAL 10 MINUTE)' : 'NULL'})`;

      db.query(sql, [name, email, hashed, token, otp], async (insertErr) => {
        if (insertErr) return res.status(500).json({ error: "Database Insert Error" });

        try {
          const verificationLink = `http://localhost:5173/verify/${token}`;
          
         await sendEmail({
  to: email,
  subject: "Confirm your Registration", // Use a professional subject
  html: method === "otp" 
    ? `
      <div style="font-family: sans-serif; max-width: 600px; margin: auto; border: 1px solid #eee; padding: 20px;">
        <h2 style="color: #333;">Welcome, ${name}!</h2>
        <p>Thank you for signing up. Please use the following code to verify your account:</p>
        <h1 style="background: #f4f4f4; padding: 10px; text-align: center; letter-spacing: 5px;">${otp}</h1>
        <p>This code will expire in 10 minutes.</p>
      </div>` 
    : `
      <div style="font-family: sans-serif; max-width: 600px; margin: auto; border: 1px solid #eee; padding: 20px;">
        <h2 style="color: #333;">Welcome to Our App, ${name}!</h2>
        <p>We're excited to have you on board. To get started, please click the button below to verify your email address:</p>
        <div style="text-align: center; margin: 30px 0;">
          <a href="${verificationLink}" 
             style="background-color: #16a34a; color: white; padding: 15px 25px; text-decoration: none; border-radius: 8px; font-weight: bold; display: inline-block;">
             Verify My Account
          </a>
        </div>
        <p style="font-size: 12px; color: #666;">If the button doesn't work, copy and paste this link into your browser:</p>
        <p style="font-size: 12px; color: #2563eb;">${verificationLink}</p>
        <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;" />
        <p style="font-size: 11px; color: #999;">If you did not create this account, you can safely ignore this email.</p>
      </div>`
});

          res.status(201).json({ message: "Registered. Check your email." });
        } catch (mailErr) {
          res.status(500).json({ error: "Account created, but email failed to send." });
        }
      });
    });
  } catch (globalErr) {
    res.status(500).json({ error: "Server crashed" });
  }
};

// ================= VERIFY LINK =================
exports.verifyLink = (req, res) => {
  const { token } = req.params;

  // Always use NOW() for comparison to match the insertion timing
  db.query(
    "SELECT * FROM users WHERE verification_token=? AND token_expiry > NOW()",
    [token],
    (err, results) => {
      if (!results || results.length === 0)
        return res.status(400).json({ error: "Invalid or expired link" });

      const user = results[0];
      db.query(
        "UPDATE users SET isVerified=TRUE, verification_token=NULL, token_expiry=NULL, otp_code=NULL, otp_expiry=NULL WHERE id=?",
        [user.id],
        () => {
          const jwtToken = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: "1h" });
          res.cookie("token", jwtToken, { httpOnly: true, sameSite: "Lax" });
          res.json({ message: "Email verified successfully" });
        }
      );
    }
  );
};

// ================= VERIFY OTP =================
exports.verifyOTP = (req, res) => {
  const { email, otp } = req.body;

  db.query(
    "SELECT * FROM users WHERE email=? AND otp_code=? AND otp_expiry > NOW()",
    [email, otp],
    (err, results) => {
      if (!results || results.length === 0)
        return res.status(400).json({ error: "Invalid or expired OTP" });

      const user = results[0];
      db.query(
        "UPDATE users SET isVerified=TRUE, otp_code=NULL, otp_expiry=NULL, verification_token=NULL, token_expiry=NULL WHERE id=?",
        [user.id],
        () => {
          const jwtToken = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: "1h" });
          res.cookie("token", jwtToken, { httpOnly: true, sameSite: "Lax" });
          res.json({ message: "OTP verified successfully" });
        }
      );
    }
  );
};

// ================= LOGIN =================
exports.login = (req, res) => {
  const { email, password } = req.body;

  db.query("SELECT * FROM users WHERE email=?", [email], async (err, results) => {
    if (err || results.length === 0) return res.status(400).json({ error: "Invalid credentials" });
    const user = results[0];

    if (!user.isVerified) return res.status(403).json({ error: "Account not verified" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ error: "Invalid credentials" });

    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: "1h" });
    res.cookie("token", token, { httpOnly: true, sameSite: "Lax" });
    res.json({ message: "Login successful" });
  });
};

// ================= RESEND VERIFICATION =================
exports.resendVerification = async (req, res) => {
  const { email, method } = req.body; 

  if (!email) return res.status(400).json({ error: "Email is required" });

  db.query("SELECT * FROM users WHERE email = ?", [email], async (err, results) => {
    if (err || results.length === 0) return res.status(404).json({ error: "User not found" });

    const user = results[0];
    if (user.isVerified) return res.status(400).json({ error: "Account already verified" });

    // Conditional Generation: Only generate what is needed
    let token = null;
    let otp = null;
    
    if (method === "link") {
      token = crypto.randomBytes(32).toString("hex");
    } else {
      otp = Math.floor(100000 + Math.random() * 900000).toString();
    }

    const sql = `UPDATE users SET 
                 verification_token=?, 
                 token_expiry=${token ? 'DATE_ADD(NOW(), INTERVAL 10 MINUTE)' : 'NULL'}, 
                 otp_code=?, 
                 otp_expiry=${otp ? 'DATE_ADD(NOW(), INTERVAL 10 MINUTE)' : 'NULL'} 
                 WHERE email=?`;

    db.query(sql, [token, otp, email], async (updateErr) => {
      if (updateErr) return res.status(500).json({ error: "Update failed" });

      try {
        const verificationLink = `http://localhost:5173/verify/${token}`;
        await sendEmail({
          to: email,
          subject: "New Verification Request",
          html: method === "otp" 
            ? `<h3>Your NEW OTP is: <b>${otp}</b></h3>` 
            : `<h3>Verify your account</h3><p>Click <a href="${verificationLink}">here</a> to verify.</p>`
        });
        res.json({ message: "New verification sent! Check your email." });
      } catch (mailErr) {
        res.status(500).json({ error: "Failed to send email" });
      }
    });
  });
};

exports.logout = (req, res) => {
  res.clearCookie("token", { httpOnly: true, sameSite: "Lax" });
  res.status(200).json({ message: "Logged out" });
};

exports.dashboard = (req, res) => {
  res.json({ message: "Protected Data Accessed" });
};