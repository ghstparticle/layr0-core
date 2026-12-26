using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "main", worker = .xruntimeWorker),
  ],
  sockets = [
    (
      name = "http",
      address = "127.0.0.1:18787",
      http = (),
      service = "main",
    ),
  ],
);

const xruntimeWorker :Workerd.Worker = (
  modules = [
    (name = "worker.js", esModule = embed "worker.js"),
    (name = "pq_vectors.js", esModule = embed "pq_vectors.js"),
  ],
  compatibilityDate = "2026-11-29",
  compatibilityFlags = ["webcrypto_modern_algorithms"],
);
