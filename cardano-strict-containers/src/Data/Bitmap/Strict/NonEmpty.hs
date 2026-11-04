{-# LANGUAGE TypeApplications #-}

-- | A compact, non-empty bitmap over a 'Data.Array.Byte.ByteArray' based on the
-- Leios certificate signers bitfield representation (CIP-164).
--
-- A 'NonEmptyBitmap' is a "Data.Bitmap.Strict" 'Bitmap' with at least one bit
-- set: @⌈n/8⌉@ bytes for @n@ bits, MSB-first, zero padding bits.
--
-- NOTE: this module is meant to be imported qualified.
module Data.Bitmap.Strict.NonEmpty (
  NonEmptyBitmap,
  mkNonEmptyBitmap,
  nonEmpty,
  toBitmap,
  bitmapRawByteArray,
  bitmapNumBits,
  fromIndices,
  toIndices,
  numSetBits,
  maxSetIndex,
) where

import Data.Array.Byte (ByteArray)
import Data.Bitmap.Strict.Internal (Bitmap, NonEmptyBitmap (..))
import qualified Data.Bitmap.Strict.Internal as Bitmap
import Data.Foldable1 (Foldable1)
import qualified Data.Foldable1 as Foldable1
import Data.IntSet.NonEmpty (NEIntSet)
import qualified Data.IntSet.NonEmpty as NEIntSet
import Data.Word (Word16)

-- | Construct a bitmap from a 'ByteArray' and the number of bits used in it.
mkNonEmptyBitmap ::
  MonadFail m =>
  -- | Number of bits, at least 1
  Int ->
  -- | Size of this byte array must accommodate exact number of bits, with no
  -- more than 7 bits of wasted space, which themselves must be set to 0. At
  -- least one of the other bits must be set to 1
  ByteArray ->
  m NonEmptyBitmap
mkNonEmptyBitmap n ba = do
  bm <- Bitmap.mkBitmap n ba
  maybe (fail "NonEmptyBitmap: no bit is set") pure (nonEmpty bm)

-- | The bitmap, if at least one of its bits is set.
nonEmpty :: Bitmap -> Maybe NonEmptyBitmap
nonEmpty bm = UnsafeNonEmptyBitmap bm <$> Bitmap.maxSetIndex bm

-- | Forget that the bitmap has a bit set.
toBitmap :: NonEmptyBitmap -> Bitmap
toBitmap = nonEmptyBitmap

-- | The bytes of a bitmap.
bitmapRawByteArray :: NonEmptyBitmap -> ByteArray
bitmapRawByteArray = Bitmap.bitmapRawByteArray . toBitmap

-- | The number of bits of a bitmap.
bitmapNumBits :: NonEmptyBitmap -> Int
bitmapNumBits = Bitmap.bitmapNumBits . toBitmap

-- | Construct a bitmap of the given number of bits from the indices that should
-- be set (flipped to 1). Fails if an index is not below the number of bits.
-- Duplicate indices set the same bit.
fromIndices ::
  (Foldable1 f, MonadFail m) =>
  -- | Number of bits
  Int ->
  f Word16 ->
  m NonEmptyBitmap
fromIndices n flipped = do
  bm <- Bitmap.fromIndices n flipped
  pure $ UnsafeNonEmptyBitmap bm (fromIntegral @Word16 @Int (Foldable1.maximum flipped))

-- | Retrieve all indices that are set (flipped to 1) in a bitmap.
toIndices :: NonEmptyBitmap -> NEIntSet
toIndices (UnsafeNonEmptyBitmap bm maxIx) =
  NEIntSet.insertSet maxIx (Bitmap.toIndices bm)

-- | The number of indices set (flipped to 1) in the bitmap: at least 1.
numSetBits :: NonEmptyBitmap -> Int
numSetBits = Bitmap.numSetBits . toBitmap

-- | The highest index set.
maxSetIndex :: NonEmptyBitmap -> Int
maxSetIndex = nonEmptyMaxSetIndex
