use pdb_client::{client::Client, parser::PdbParser};

fn main() -> Result<(),Box<dyn std::error::Error>> {
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 3 {
        println!("usage: {} <guid> <pdb name>", args[0]);
        std::process::exit(1);
    }

    let guid = &args[1];
    let pdb_name = &args[2];

    let pdb_bytes = Client::get_pdb(pdb_name, guid)?;
    let pdb_path = Client::pdb_folder(pdb_name, guid) + pdb_name;
    Client::download(&pdb_path, pdb_bytes)?;

    let pdb = PdbParser::parse(&pdb_path)?;
    let conf_path = Client::pdb_folder(pdb_name, guid) + &pdb_name.replace(".pdb", ".conf");
    println!("write conf to: {conf_path}");
    pdb.export(&conf_path)?;

    Ok(())
}
