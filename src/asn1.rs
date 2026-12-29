use anyhow::{bail, Result};

fn read_tlv(buf: &[u8], pos: usize) -> Result<(u8, &[u8], usize)> {
    if pos + 2 > buf.len() {
        bail!("TLV truncado");
    }
    let tag = buf[pos];
    let mut i = pos + 1;
    let mut len = buf[i] as usize;
    i += 1;

    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n == 0 || n > 4 || i + n > buf.len() {
            bail!("comprimento longo inválido");
        }
        len = 0;
        for _ in 0..n {
            len = (len << 8) | buf[i] as usize;
            i += 1;
        }
    }
    if i + len > buf.len() {
        bail!("conteúdo truncado");
    }
    Ok((tag, &buf[i..i + len], i + len))
}

fn collect(buf: &[u8], out: &mut Vec<Vec<u8>>) -> Result<()> {
    let mut pos = 0;
    while pos < buf.len() {
        let (tag, val, next) = read_tlv(buf, pos)?;
        match tag {
            0x30 | 0x31 => collect(val, out)?,
            0x04 => out.push(val.to_vec()),
            _ => {}
        }
        pos = next;
    }
    Ok(())
}

/// Devolve todo OCTET STRING encontrado na árvore DER.
pub fn octets(der: &[u8]) -> Result<Vec<Vec<u8>>> {
    let (tag, body, _) = read_tlv(der, 0)?;
    if tag != 0x30 {
        bail!("esperava SEQUENCE");
    }
    let mut out = Vec::new();
    collect(body, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extrai_octet_string_aninhado() {
        let der = [0x30, 0x0A, 0x30, 0x04, 0x06, 0x02, 0x2A, 0x03, 0x04, 0x02, 0x41, 0x42];
        assert_eq!(octets(&der).unwrap(), vec![b"AB".to_vec()]);
    }

    #[test]
    fn rejeita_truncado() {
        assert!(octets(&[0x30, 0x05, 0x04]).is_err());
    }
}