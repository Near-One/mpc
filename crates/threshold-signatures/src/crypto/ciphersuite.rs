// Generic Ciphersuite Trait

use frost_core::{Field, Group};
use zeroize::Zeroize;

pub enum BytesOrder {
    BigEndian,
    LittleEndian,
}

pub trait ScalarSerializationFormat {
    fn bytes_order() -> BytesOrder;
}

/// Requires [`Zeroize`] scalars. Types holding secrets need it to derive
/// [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop).
pub trait Ciphersuite:
    frost_core::Ciphersuite<Group: Group<Field: Field<Scalar: Zeroize>>> + ScalarSerializationFormat
{
}
