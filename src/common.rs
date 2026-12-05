use crate::algs;
use crate::cbor::{Decoder, Error, Type};
use crate::errors::{CoseError, CoseField, CoseResultWithRet};
use crate::keys;

pub(crate) fn allows(key_ops: &[i32], op: i32) -> bool {
    key_ops.is_empty() || key_ops.contains(&op)
}

pub(crate) fn text_int_to_id(
    d: &mut Decoder,
    to_id: fn(&str) -> CoseResultWithRet<i32>,
) -> CoseResultWithRet<i32> {
    match d.peek()? {
        Type::Text => to_id(&d.text()?),
        Type::UInt | Type::NInt => Ok(d.i32()?),
        _ => Err(CoseError::InvalidCoseStructure),
    }
}

pub(crate) fn required<T>(field: &Option<T>, name: CoseField) -> Result<&T, CoseError> {
    field.as_ref().ok_or(CoseError::Missing(name))
}

fn id_of(table: &[(&str, i32)], name: &str) -> Option<i32> {
    table.iter().find(|(n, _)| *n == name).map(|&(_, id)| id)
}

pub(crate) fn get_alg_id(alg: &str) -> CoseResultWithRet<i32> {
    id_of(algs::ALG_NAMES, alg).ok_or(CoseError::Invalid(CoseField::Alg))
}

pub(crate) fn get_kty_id(kty: &str) -> CoseResultWithRet<i32> {
    id_of(keys::KTY_NAMES, kty).ok_or_else(|| CoseError::Invalid(CoseField::Kty))
}

pub(crate) fn get_crv_id(crv: &str) -> CoseResultWithRet<i32> {
    id_of(keys::CURVE_NAMES, crv).ok_or_else(|| CoseError::Invalid(CoseField::Crv))
}
pub(crate) fn get_key_op_id(key_op: &str) -> CoseResultWithRet<i32> {
    id_of(keys::KEY_OP_NAMES, key_op).ok_or_else(|| CoseError::Invalid(CoseField::KeyOp))
}

pub(crate) fn ph_bstr(bytes: Result<Vec<u8>, Error>) -> CoseResultWithRet<Vec<u8>> {
    let value = bytes.map_err(|_| CoseError::InvalidCoseStructure)?;
    Ok(if value == [0xA0] { Vec::new() } else { value })
}
