use super::*;
use crate::app::spec::Protocol;

const SIMPLE: &str = "stack:\n  name: demo\n  services:\n    web:\n      image: nginx\n";

const PUBLIC_SERVICES: &str = "stack:
  name: frontend
  services:
    web:
      image: nginx
      ports:
        - {name: http, port: 80, protocol: http}
        - {name: admin, port: 8081, protocol: http}
    api:
      image: nginx
      ports:
        - {name: rpc, port: 8080, protocol: h2c}
        - {name: debug, port: 9000, protocol: tcp}
    internal:
      image: nginx
      ports:
        - {name: http, port: 8080, protocol: http}
";

fn public_stack(targets: &str) -> String {
    PUBLIC_SERVICES.replace("  services:", &format!("  public: {targets}\n  services:"))
}

mod files;
mod public;
mod selection;
mod services;
mod templates;
