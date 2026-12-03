-- | A compact bitmap over a 'Data.Array.Byte.ByteArray' based on the Leios
-- certificate signers bitfield representation (CIP-164).
--
-- A 'Bitmap' of @n@ bits is well-formed by construction: it is stored in
-- exactly @⌈n/8⌉@ bytes, MSB-first (index @i@ is bit @7 - i mod 8@ of byte
-- @i div 8@), and its padding bits after the last index are zero. It may have
-- no bit set; "Data.Bitmap.Strict.NonEmpty" has the non-empty variant.
--
-- NOTE: this module is meant to be imported qualified.
module Data.Bitmap.Strict (
  Bitmap,
  mkBitmap,
  bitmapRawByteArray,
  bitmapNumBits,
  fromIndices,
  toIndices,
  numSetBits,
  maxSetIndex,
) where

import Data.Bitmap.Strict.Internal (
  Bitmap,
  bitmapNumBits,
  bitmapRawByteArray,
  fromIndices,
  maxSetIndex,
  mkBitmap,
  numSetBits,
  toIndices,
 )
