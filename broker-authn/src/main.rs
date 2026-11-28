use broker_authn::{Config, Rejected, verify};
use std::{
    io::{self, Read},
    process::ExitCode,
};

fn main() -> ExitCode {
    let outcome = (|| {
        let path = std::env::args().nth(1).ok_or(Rejected::Unavailable)?;
        let file = std::fs::File::open(path).map_err(|_| Rejected::Unavailable)?;
        let mut config = Vec::new();
        file.take(65537)
            .read_to_end(&mut config)
            .map_err(|_| Rejected::Unavailable)?;
        if config.len() > 65536 {
            return Err(Rejected::Unavailable);
        }
        let config: Config = serde_json::from_slice(&config).map_err(|_| Rejected::Unavailable)?;
        let mut token = String::new();
        io::stdin()
            .take(8193)
            .read_to_string(&mut token)
            .map_err(|_| Rejected::InvalidToken)?;
        verify(&config, &token)
    })();
    match outcome {
        Ok(identity) => {
            println!("{}", serde_json::to_string(&identity).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(Rejected::InvalidToken) => ExitCode::from(1),
        Err(Rejected::Unavailable) => ExitCode::from(2),
    }
}
