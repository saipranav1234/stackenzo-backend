const nodemailer = require("nodemailer");

const sendEmail = async ({ to, subject, html }) => {
  try {
    const transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 587,
      secure: false, // Must be false for port 587
      auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS,
      },
      tls: {
        // This prevents "self-signed certificate" errors
        rejectUnauthorized: false 
      }
    });

    console.log("-> Attempting SMTP delivery to:", to);

    await transporter.sendMail({
      from: `"Support" <${process.env.EMAIL_USER}>`,
      to: to,
      subject: subject,
      html: html,
    });

    console.log("✅ SUCCESS: Email dispatched.");
  } catch (err) {
    console.log("❌ NODEMAILER ERROR DETAILS:", err.message);
    throw err; 
  }
};

module.exports = sendEmail;