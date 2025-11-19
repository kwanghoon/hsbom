{-# LANGUAGE OverloadedStrings #-}

module HSBOM.ParserSpec (spec) where

import Test.Hspec
import qualified Data.Text as T
import HSBOM.Parser
import HSBOM.Types

spec :: Spec
spec = do
    describe "parseCabalContent" $ do
        it "parses simple build-depends" $ do
            let content = T.unlines
                    [ "library"
                    , "  build-depends:"
                    , "      base >=4.7 && <5"
                    , "    , text"
                    , "    , containers"
                    ]
            let deps = parseCabalContent content
            length deps `shouldBe` 2  -- base is filtered out
            
        it "filters out base packages" $ do
            let content = "build-depends: base, text, ghc-prim"
            let deps = parseCabalContent content
            map depName deps `shouldNotContain` ["base", "ghc-prim"]
            map depName deps `shouldContain` ["text"]
