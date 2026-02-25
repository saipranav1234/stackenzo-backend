require("dotenv").config();
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");

const routes = require("./routes/authRoutes");

const app = express();

// 🔥 THIS IS CRITICAL
app.use(express.json());  

app.use(cookieParser());

app.use(
  cors({
    origin: "http://localhost:5173",
    credentials: true,
  })
);

console.log("EMAIL USER:", process.env.EMAIL_USER);
console.log("EMAIL PASS:", process.env.EMAIL_PASS ? "Loaded" : "Missing");

// 🔥 ROUTES MUST COME AFTER express.json()
app.use("/api", routes);

app.listen(8000, () => {
  console.log("Server running on port 5000");
});