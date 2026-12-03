module Main (main) where

import qualified Test.Cardano.Base.BytesSpec as Bytes
import qualified Test.Cardano.Base.IP as IP
import Test.Hspec (describe, hspec)

main :: IO ()
main = hspec $ describe "cardano-base" $ do
  Bytes.spec
  IP.spec
