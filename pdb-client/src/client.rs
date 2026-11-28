use std::io::{Read, Write};

use log::info;
use ureq::Error;


const MS_SYMBOL_BASE_URL: &str = "https://msdl.microsoft.com/download/symbols";

pub struct Client;

impl Client {
    pub fn get_pdb(pdb_name: &str, guid: &str) -> Result<Vec<u8>, Error> {
        let pdb_path = Self::pdb_folder(pdb_name, guid) + pdb_name;
        if std::fs::exists(&pdb_path)? {
            info!("already downloaded: {pdb_path}");

            Ok(std::fs::read(&pdb_path)?)
        } else {
            let url = format!("{MS_SYMBOL_BASE_URL}/{pdb_name}/{guid}/{pdb_name}");
            info!("downloading from: {url}");

            let mut response = ureq::get(url).call()?;
            let size = response.headers().get("Content-Length").unwrap().to_str().unwrap().parse::<usize>().unwrap();
            let mut reader = response.body_mut().as_reader();
            let mut data = vec![0; size];
            reader.read_exact(&mut data)?;

            Ok(data)
        }
    }

    pub fn pdb_folder(pdb_name: &str, guid: &str) -> String {
        format!("{}/{pdb_name}/{guid}/", std::env::var("QMEM_DATA_DIR").as_deref().unwrap_or("../.data"))
    }

    pub fn download(pdb_path: &str, data: Vec<u8>) -> std::io::Result<()> {
        if std::fs::exists(pdb_path)? {
            return Ok(());
        }

        info!("storing pdb at: {pdb_path}");

        let pdb_path = std::path::Path::new(pdb_path);
        std::fs::create_dir_all(pdb_path.parent().unwrap_or(std::path::Path::new("")))?;

        let mut file = std::fs::File::create(pdb_path)?;
        file.write_all(&data)?;

        Ok(())
    }
}
