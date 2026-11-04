{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE TypeApplications #-}

-- | Representation and implementation shared by "Data.Bitmap.Strict" and
-- "Data.Bitmap.Strict.NonEmpty".
--
-- The constructors exported here can break the invariants: use the public
-- modules instead. This module has no stability guarantee.
module Data.Bitmap.Strict.Internal (
  -- * Bitmap
  Bitmap (..),
  mkBitmap,
  fromIndices,
  toIndices,
  numSetBits,
  maxSetIndex,
  bitmapRawByteArray,
  bitmapNumBits,

  -- * NonEmptyBitmap
  NonEmptyBitmap (..),

  -- * Helpers
  numBytesFromBits,
  lastByteMask,
) where

import Control.DeepSeq (NFData)
import Control.Monad (forM_, unless, when)
import Data.Array.Byte (ByteArray)
import Data.Bits (
  complement,
  countTrailingZeros,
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
  writeByteArray,
 )
import Data.Word (Word16, Word8)
import GHC.Generics (Generic)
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
  deriving stock (Show, Eq, Ord, Generic)
  deriving anyclass (NFData)
  deriving (NoThunks) via OnlyCheckWhnfNamed "Bitmap" Bitmap

-- | A 'Bitmap' with at least one bit set, and its highest set index.
data NonEmptyBitmap = UnsafeNonEmptyBitmap
  { nonEmptyBitmap :: !Bitmap
  , nonEmptyMaxSetIndex :: !Int
  }
  deriving stock (Show, Eq, Ord, Generic)
  deriving anyclass (NFData)
  deriving (NoThunks) via OnlyCheckWhnfNamed "NonEmptyBitmap" NonEmptyBitmap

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

-- | The highest index set, or 'Nothing' when no bit is set. It scans the bytes
-- from the end, so it stops at the first non-zero byte.
maxSetIndex :: Bitmap -> Maybe Int
maxSetIndex (UnsafeBitmap ba _) = go (sizeofByteArray ba - 1)
  where
    go byteIx
      | byteIx < 0 = Nothing
      | w == 0 = go (byteIx - 1)
      | otherwise = Just (8 * byteIx + 7 - countTrailingZeros w)
      where
        w = indexByteArray ba byteIx :: Word8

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
