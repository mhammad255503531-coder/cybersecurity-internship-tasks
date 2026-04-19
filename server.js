const express = require("express");
const cors = require("cors");
const validator = require("validator");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const logger = require("./logger");
const https = require("https");
const fs = require("fs");

const app = express();

var corsOptions = {
  origin: "http://localhost:8081"
};

app.use(cors(corsOptions));
app.use(helmet());

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// GLOBAL REQUEST LOGGER (WITH BODY)
app.use((req, res, next) => {
  logger.info(`${req.method} ${req.url} - IP: ${req.ip} - Body: ${JSON.stringify(req.body)}`);
  next();
});

const db = require("./app/models");
const Role = db.role;
const User = db.user;

db.sequelize.sync({ force: true }).then(() => {
  console.log("Database synced");
  logger.info("Database synced");
  initial();
});

app.get("/", (req, res) => {
  logger.info("Root endpoint accessed");
  res.json({ message: "Server is running" });
});

require("./app/routes/auth.routes")(app);
require("./app/routes/user.routes")(app);

// SIGNUP
app.post("/signup", async (req, res) => {
  const { username, email, password } = req.body;

  logger.info(`Signup attempt - username: ${username}, email: ${email}`);

  if (username && username.includes("<script>")) {
    logger.warn(`XSS attempt detected: ${username}`);
  }

  if (!validator.isEmail(email)) {
    logger.warn("Invalid email during signup");
    return res.status(400).send("Invalid email");
  }

  if (validator.isEmpty(password)) {
    logger.warn("Empty password during signup");
    return res.status(400).send("Password required");
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      username,
      email,
      password: hashedPassword
    });

    logger.info("User registered successfully");

    res.send({ message: "User registered successfully", user });
  } catch (err) {
    logger.error("Signup error: " + err.message);
    res.status(500).send({ message: err.message });
  }
});

// LOGIN
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  logger.info(`Login attempt: ${username}`);

  try {
    const user = await User.findOne({
      where: { username }
    });

    if (!user) {
      logger.warn("User not found");
      return res.status(404).send({ message: "User not found" });
    }

    const passwordIsValid = await bcrypt.compare(password, user.password);

    if (!passwordIsValid) {
      logger.warn("Invalid password attempt");
      return res.status(401).send({ message: "Invalid password" });
    }

    const token = jwt.sign({ id: user.id }, "secretkey", {
      expiresIn: 86400
    });

    logger.info("User logged in successfully");

    res.status(200).send({
      id: user.id,
      username: user.username,
      email: user.email,
      accessToken: token
    });
  } catch (err) {
    logger.error("Login error: " + err.message);
    res.status(500).send({ message: err.message });
  }
});

// PROFILE
app.get("/profile", (req, res) => {
  const authHeader = req.headers["authorization"];

  if (!authHeader) {
    logger.warn("No token provided");
    return res.status(403).send({ message: "No token provided" });
  }

  const parts = authHeader.split(" ");
  if (parts.length !== 2 || parts[0] !== "Bearer") {
    logger.warn("Invalid token format");
    return res.status(401).send({ message: "Unauthorized" });
  }

  const token = parts[1];

  try {
    const decoded = jwt.verify(token, "secretkey");
    logger.info(`Profile accessed by userId: ${decoded.id}`);
    res.send({ message: "Protected data", userId: decoded.id });
  } catch (err) {
    logger.warn("Invalid or expired token");
    res.status(401).send({ message: "Unauthorized" });
  }
});

const PORT = 8080;

// HTTPS SERVER (FINAL)
const httpsOptions = {
  pfx: fs.readFileSync(__dirname + "/server.pfx"),
  passphrase: "1234"
};

https.createServer(httpsOptions, app).listen(PORT, () => {
  console.log(`HTTPS server running on port ${PORT}`);
  logger.info(`HTTPS server started on port ${PORT}`);
});

function initial() {
  Role.create({ id: 1, name: "user" });
  Role.create({ id: 2, name: "moderator" });
  Role.create({ id: 3, name: "admin" });
}