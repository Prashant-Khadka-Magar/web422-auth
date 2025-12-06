/********************************************************************************
 *  WEB422 – Assignment 3
 *
 *  User API - server.js
 *
 ********************************************************************************/

const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
dotenv.config();


const userService = require("./user-service.js");

// 🔐 Authentication imports
const jwt = require("jsonwebtoken");
const passport = require("passport");
const passportJWT = require("passport-jwt");


const app = express();
const HTTP_PORT = process.env.PORT || 8080;

// Middleware
app.use(express.json());
app.use(cors());

// 🔐 JWT / Passport setup (same pattern as course notes)

const ExtractJwt = passportJWT.ExtractJwt;
const JwtStrategy = passportJWT.Strategy;

let jwtOptions = {};
jwtOptions.jwtFromRequest = ExtractJwt.fromAuthHeaderWithScheme("JWT");
jwtOptions.secretOrKey = process.env.JWT_SECRET;

// This is called for every request to a protected route
const strategy = new JwtStrategy(jwtOptions, (jwt_payload, next) => {
  // jwt_payload is the object we signed in /login ( {_id, userName} )
  // We don't need to hit the DB here – just pass payload through
  if (jwt_payload && jwt_payload._id) {
    return next(null, jwt_payload);
  } else {
    return next(null, false);
  }
});

passport.use(strategy);
app.use(passport.initialize());

// ---------------------- ROUTES ----------------------

// Register
app.post("/api/user/register", (req, res) => {
  userService
    .registerUser(req.body)
    .then((msg) => {
      res.json({ message: msg });
    })
    .catch((msg) => {
      res.status(422).json({ message: msg });
    });
});

// Login - must return a signed JWT token
app.post("/api/user/login", (req, res) => {
  userService
    .checkUser(req.body)
    .then((user) => {
      // Build the payload for the token
      const payload = {
        _id: user._id,
        userName: user.userName,
      };

      // Sign the payload using the secret from .env
      const token = jwt.sign(payload, process.env.JWT_SECRET);

      // Return the token to the client
      res.json({
        message: "login successful",
        token: token,
      });
    })
    .catch((msg) => {
      res.status(422).json({ message: msg });
    });
});

// Get favourites (protected)
app.get(
  "/api/user/favourites",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    userService
      .getFavourites(req.user._id)
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

// Add favourite (protected)
app.put(
  "/api/user/favourites/:id",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    userService
      .addFavourite(req.user._id, req.params.id)
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

// Remove favourite (protected)
app.delete(
  "/api/user/favourites/:id",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    userService
      .removeFavourite(req.user._id, req.params.id)
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

// ---------------------- START SERVER ----------------------

userService
  .connect()
  .then(() => {
    app.listen(HTTP_PORT, () => {
      console.log(`API listening on: ${HTTP_PORT}`);
    });
  })
  .catch((err) => {
    console.log("unable to start the server: " + err);
    process.exit();
  });
