const express = require("express");
const router = express.Router();
const auth = require("../controllers/authController");
const protect = require("../middleware/authMiddleware");

router.post("/register", auth.register);
router.get("/verify/:token", auth.verifyLink);
router.post("/verify-otp", auth.verifyOTP);
router.post("/login", auth.login);
router.get("/dashboard", protect, auth.dashboard);
router.get("/logout", auth.logout);
router.post("/resend-verification", auth.resendVerification);

module.exports = router;