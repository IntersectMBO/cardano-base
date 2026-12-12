{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE TypeApplications #-}

-- | A compact bitmap over a 'Data.Array.Byte.ByteArray' based on the Leios
-- certificate signers bitfield representation (CIP-164).
--
-- A 'Bitmap' of @n@ bits is well-formed by construction: it is stored in
-- exactly @⌈n/8⌉@ bytes, MSB-first (index @i@ is bit @7 - i mod 8@ of byte
-- @i div 8@), and its padding bits after the last index are zero.
--
-- NOTE: this module is meant to be imported qualified.
module Data.Bitmap.Strict (
  Bitmap,
  mkBitmap,
  maskPadding,
  bitmapRawByteArray,
  bitmapNumBits,
  fromIndices,
  toIndices,
  numSetBits,
) where

import Control.DeepSeq (NFData (..), rwhnf)
import Control.Monad (forM_, unless, when)
import Data.Array.Byte (ByteArray)
import Data.Bits (
  complement,
  popCount,
  setBit,
  shiftR,
  testBit,
  unsafeShiftL,
  (.&.),
 )
import Data.Foldable (find)
import Data.IntSet (IntSet)
import qualified Data.IntSet as IntSet
import Data.Primitive.ByteArray (
  fillByteArray,
  indexByteArray,
  newByteArray,
  readByteArray,
  runByteArray,
  sizeofByteArray,
  thawByteArray,
  writeByteArray,
 )
import Data.Word (Word16, Word8)
import NoThunks.Class (NoThunks, OnlyCheckWhnfNamed (..))

-- | A bitmap over a fixed number of bits, possibly empty: bit @i@ set iff
-- index @i@ is set.
--
-- A bitmap of @n@ bits is stored in exactly @⌈n/8⌉@ bytes, MSB-first (index
-- @i@ is bit @7 - i mod 8@ of byte @i div 8@), and its padding bits after the
-- last index are zero. Each set of indices thus has a single representation.
data Bitmap = UnsafeBitmap
  { bitmapBytes :: !ByteArray
  , bitmapBits :: !Int
  }
  deriving stock (Show, Eq, Ord)
  deriving (NoThunks) via OnlyCheckWhnfNamed "Bitmap" Bitmap

-- | Both fields are strict. No 'GHC.Generics.Generic' instance, which would
-- give a way around 'mkBitmap'.
instance NFData Bitmap where
  rnf = rwhnf

-- | Construct a bitmap from a 'ByteArray' and the number of bits used in it.
mkBitmap ::
  MonadFail m =>
  -- | Number of bits
  Int ->
  -- | Size of this byte array must accommodate exact number of bits, with no
  -- more than 7 bits of wasted space, which themselves must be set to 0
  ByteArray ->
  m Bitmap
mkBitmap n ba = do
  when (n < 0) $
    fail $
      "Bitmap: number of bits must not be negative, got " <> show n
  unless (sizeofByteArray ba == nBytes) $
    fail $
      "Bitmap: expected "
        <> show nBytes
        <> " bytes for "
        <> show n
        <> " bits, got "
        <> show (sizeofByteArray ba)
  unless (n == 0 || indexByteArray @Word8 ba (nBytes - 1) .&. complement (lastByteMask n) == 0) $
    fail $
      "Bitmap: padding bits after bit " <> show (n - 1) <> " are not zero"
  pure $ UnsafeBitmap ba n
  where
    nBytes = numBytesFromBits n

-- | Zero the padding bits after bit @n - 1@, for formats that ignore them:
-- @'mkBitmap' n ('maskPadding' n ba)@ accepts any padding. Leaves the rest
-- unchanged, wrong lengths included, so 'mkBitmap' still rejects those.
maskPadding :: Int -> ByteArray -> ByteArray
maskPadding n ba
  | n > 0 && sizeofByteArray ba == nBytes = runByteArray $ do
      mba <- thawByteArray ba 0 nBytes
      w <- readByteArray @Word8 mba (nBytes - 1)
      writeByteArray mba (nBytes - 1) (w .&. lastByteMask n)
      pure mba
  | otherwise = ba
  where
    nBytes = numBytesFromBits n

-- | Construct a bitmap of the given number of bits from the indices that should
-- be set (flipped to 1). Fails if the number of bits is negative or an index is
-- not below it. Duplicate indices set the same bit.
fromIndices ::
  (Foldable f, MonadFail m) =>
  -- | Number of bits
  Int ->
  f Word16 ->
  m Bitmap
fromIndices n flipped = do
  when (n < 0) $
    fail $
      "Bitmap.fromIndices: number of bits must not be negative, got " <> show n
  forM_ (find ((>= n) . fromIntegral @Word16 @Int) flipped) $ \i ->
    fail $
      "Bitmap.fromIndices: index " <> show i <> " is not below " <> show n <> " bits"
  pure $ UnsafeBitmap bytes n
  where
    nBytes = numBytesFromBits n
    bytes = runByteArray $ do
      mba <- newByteArray nBytes
      fillByteArray mba 0 nBytes 0
      forM_ flipped $ \i16 -> do
        let i = fromIntegral @Word16 @Int i16
            byteIx = i `shiftR` 3
            bitIx = 7 - (i .&. 7)
        w <- readByteArray @Word8 mba byteIx
        writeByteArray mba byteIx (w `setBit` bitIx)
      pure mba

-- | Retrieve all indices that are set (flipped to 1) in a bitmap.
toIndices :: Bitmap -> IntSet
toIndices (UnsafeBitmap ba _) =
  IntSet.fromDistinctAscList
    [ byteIx * 8 + bitIx
    | byteIx <- [0 .. sizeofByteArray ba - 1]
    , let w = indexByteArray ba byteIx :: Word8
    , w /= 0
    , bitIx <- [0 .. 7]
    , testBit w (7 - bitIx)
    ]

-- | The number of indices set (flipped to 1) in the bitmap.
numSetBits :: Bitmap -> Int
numSetBits (UnsafeBitmap ba _) =
  sum
    [ popCount (indexByteArray ba i :: Word8)
    | i <- [0 .. sizeofByteArray ba - 1]
    ]

-- | The bytes of a bitmap.
bitmapRawByteArray :: Bitmap -> ByteArray
bitmapRawByteArray = bitmapBytes

-- | The number of bits of a bitmap.
bitmapNumBits :: Bitmap -> Int
bitmapNumBits = bitmapBits

-- | Number of bytes necessary to store the supplied number of bits.
numBytesFromBits :: Int -> Int
numBytesFromBits n = (n + 7) `quot` 8

-- | The bits of the last byte that hold indices, for @n > 0@ bits.
lastByteMask :: Int -> Word8
lastByteMask n =
  complement (fromIntegral ((1 :: Int) `unsafeShiftL` (7 - (n - 1) `rem` 8)) - 1)
