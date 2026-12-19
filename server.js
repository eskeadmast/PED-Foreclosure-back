const mongoose = require("mongoose");
const dotenv = require("dotenv");

const app = require("./app");

const net = require("net");

app.get("/mongodb-diagnostic", (req, res) => {
  const host = "cluster0-shard-00-02.orggz.mongodb.net";

  const socket = net.connect(27017, host);

  socket.setTimeout(10000);

  socket.on("connect", () => {
    socket.destroy();

    res.status(200).json({
      status: "SUCCESS",
      message: "Render can connect to MongoDB Atlas!",
    });
  });

  socket.on("timeout", () => {
    socket.destroy();

    res.status(504).json({
      status: "TIMEOUT",
      message: "Render cannot establish a TCP connection to MongoDB Atlas.",
    });
  });

  socket.on("error", (err) => {
    res.status(500).json({
      status: "ERROR",
      message: err.message,
    });
  });
});


process.on("uncaughtException", (err) => {
  console.log("UNCAUGHT EXCEPTION! Shutting down....");
  console.log(err.name, err.message);
  process.exit(1);
});

dotenv.config({ path: "./config.env" });

const DB = process.env.DATABASE.replace(
  "<PASSWORD>",
  process.env.DATABASE_PASSWORD,
);
mongoose
  .connect(DB, { autoIndex: true })
  .then((con) => console.log("DB connection successful!"))
  .catch((err) => console.error(err));

const port = process.env.PORT || 3000;

const server = app.listen(port, () =>
  console.log(`App running on port ${port}...`),
);

process.on("unhandledRejection", (err) => {
  console.log("UNHANDLED REJECTION! Shutting down....");
  console.log(err.name, err.message);
  server.close(() => {
    process.exit(1);
  });
});
