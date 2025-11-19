{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE OverloadedStrings #-}

module HSBOM.Types
    ( Advisory(..)
    , AffectedPackage(..)
    , VersionRange(..)
    , Reference(..)
    , Dependency(..)
    , VulnerabilityMatch(..)
    , SBOMDatabase(..)
    , affectedPackageName
    , getAffectedPackages
    ) where

import Data.Text (Text)
import Data.Time (UTCTime)
import Data.Map.Strict (Map)
import Data.Aeson (ToJSON, FromJSON)
import GHC.Generics (Generic)

-- | Version range for vulnerability
data VersionRange = VersionRange
    { vrIntroduced :: Maybe Text
    , vrFixed :: Maybe Text
    } deriving (Show, Eq, Generic)

instance ToJSON VersionRange
instance FromJSON VersionRange

-- | Reference to external resources
data Reference = Reference
    { refType :: Text  -- REPORT, FIX, ADVISORY, etc.
    , refUrl :: Text
    } deriving (Show, Eq, Generic)

instance ToJSON Reference
instance FromJSON Reference

-- | Information about affected package
data AffectedPackage = AffectedPackage
    { apPackage :: Maybe Text
    , apGhcComponent :: Maybe Text
    , apCvss :: Text
    , apArch :: [Text]
    , apOs :: [Text]
    , apDeclarations :: Map Text Text
    , apVersions :: [VersionRange]
    } deriving (Show, Eq, Generic)

instance ToJSON AffectedPackage
instance FromJSON AffectedPackage

-- | Get package or component name
affectedPackageName :: AffectedPackage -> Text
affectedPackageName pkg = case apPackage pkg of
    Just name -> name
    Nothing -> case apGhcComponent pkg of
        Just comp -> "ghc:" <> comp
        Nothing -> "unknown"

-- | Security advisory
data Advisory = Advisory
    { advId :: Text
    , advDate :: Maybe UTCTime
    , advCwe :: [Int]
    , advCapec :: [Int]
    , advKeywords :: [Text]
    , advAliases :: [Text]
    , advRelated :: [Text]
    , advAffected :: [AffectedPackage]
    , advReferences :: [Reference]
    , advSummary :: Text
    , advDetails :: Text
    } deriving (Show, Eq, Generic)

instance ToJSON Advisory
instance FromJSON Advisory

-- | Get list of affected package names
getAffectedPackages :: Advisory -> [Text]
getAffectedPackages adv = map affectedPackageName (advAffected adv)

-- | Project dependency
data Dependency = Dependency
    { depName :: Text
    , depVersion :: Maybe Text
    , depVersionConstraint :: Maybe Text
    } deriving (Show, Eq, Generic)

instance ToJSON Dependency
instance FromJSON Dependency

-- | Vulnerability match between dependency and advisory
data VulnerabilityMatch = VulnerabilityMatch
    { vmDependency :: Dependency
    , vmAdvisory :: Advisory
    , vmAffectedPackage :: AffectedPackage
    } deriving (Show, Eq, Generic)

instance ToJSON VulnerabilityMatch
instance FromJSON VulnerabilityMatch

-- | SBOM Database
data SBOMDatabase = SBOMDatabase
    { dbAdvisories :: [Advisory]
    , dbPackageIndex :: Map Text [Advisory]
    } deriving (Show, Eq, Generic)

instance ToJSON SBOMDatabase
instance FromJSON SBOMDatabase
