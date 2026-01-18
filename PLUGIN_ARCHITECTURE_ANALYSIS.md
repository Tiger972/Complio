# Complio - Analyse Architecture pour Système de Plugins

**Date**: 2026-01-18
**Objectif**: Implémenter un système de plugins pour ajouter des frameworks premium (HDS, NIST, etc.) via `complio-pro`

---

## 📋 Table des Matières

1. [Résumé Exécutif](#résumé-exécutif)
2. [Architecture Actuelle](#architecture-actuelle)
3. [Système de Découverte des Tests](#système-de-découverte-des-tests)
4. [Flow d'Exécution d'un Scan](#flow-dexécution-dun-scan)
5. [Système de Licensing](#système-de-licensing)
6. [Points d'Injection pour Plugins](#points-dinjection-pour-plugins)
7. [Architecture Proposée](#architecture-proposée)
8. [Plan d'Implémentation](#plan-dimplémentation)
9. [Exemples de Code](#exemples-de-code)

---

## 1. Résumé Exécutif

### État Actuel
- **40 tests ISO 27001:2022** implémentés et fonctionnels
- **Tests hardcodés** dans `complio/core/registry.py` (imports explicites)
- **Système de licensing** opérationnel avec validation de features
- **Architecture modulaire** mais sans mécanisme de plugins

### Objectif
Créer un système de plugins basé sur **Python Entry Points** permettant:
- Installation de packages premium séparés (`complio-pro`)
- Découverte automatique des tests via entry points
- Téléchargement automatique lors de `complio activate` avec licence premium
- Coexistence des tests gratuits (ISO 27001) et premium (HDS, NIST, etc.)

---

## 2. Architecture Actuelle

### 2.1 Structure du Projet

```
complio/
├── cli/
│   ├── commands/
│   │   ├── activate.py          # Activation de licence
│   │   ├── scan.py              # Commande scan principale
│   │   └── ...
│   └── main.py                  # Point d'entrée CLI
├── core/
│   ├── registry.py              # ⚠️ CRITIQUE: Enregistrement hardcodé des tests
│   └── runner.py                # Exécution des tests
├── licensing/
│   ├── validator.py             # Validation de licence et features
│   ├── models.py                # Modèles de données
│   └── exceptions.py            # Exceptions métier
├── tests_library/               # ⚠️ CRITIQUE: Bibliothèque de tests
│   ├── base.py                  # Classe abstraite ComplianceTest
│   ├── infrastructure/          # Tests infrastructure (12 tests)
│   ├── network/                 # Tests réseau (11 tests)
│   ├── identity/                # Tests IAM (7 tests)
│   ├── logging/                 # Tests logging (10 tests)
│   ├── storage/                 # Tests storage (6 tests)
│   └── security/                # Tests security (1 test)
└── config/
    └── settings.py              # Configuration globale
```

### 2.2 Fichiers Critiques

#### `pyproject.toml` - Point d'Entrée Actuel

```toml
[tool.poetry.scripts]
complio = "complio.cli.main:cli"
```

**Points Clés**:
- Un seul entry point CLI
- Pas de déclaration de plugins
- Aucun mécanisme d'extension

#### `complio/core/registry.py` - LE PROBLÈME PRINCIPAL

**Ligne 1-69**: Imports hardcodés de TOUS les tests
```python
from complio.tests_library.infrastructure.s3_encryption import S3EncryptionTest
from complio.tests_library.infrastructure.ec2_security_groups import EC2SecurityGroupTest
# ... 38 autres imports explicites ...
from complio.tests_library.logging.eventbridge_rules import EventBridgeRulesTest
```

**Ligne 92-144**: Enregistrement manuel dans `_register_tests()`
```python
def _register_tests(self) -> None:
    """Register all available compliance tests."""
    self._tests["s3_encryption"] = S3EncryptionTest
    self._tests["ec2_security_groups"] = EC2SecurityGroupTest
    # ... 38 autres enregistrements manuels ...
    self._tests["eventbridge_rules"] = EventBridgeRulesTest
```

**Problème**:
- ❌ Impossible d'ajouter des tests sans modifier le code source
- ❌ Pas de découverte dynamique
- ❌ Couplage fort avec la bibliothèque de tests

---

## 3. Système de Découverte des Tests

### 3.1 Flow Actuel (Hardcodé)

```
┌─────────────────────────────────────────────────────────────┐
│ 1. IMPORTATION (registry.py lignes 1-69)                   │
│    from tests_library.infrastructure.s3_encryption import  │
│    S3EncryptionTest                                         │
└───────────────────┬─────────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────┐
│ 2. ENREGISTREMENT (registry.py ligne 92-144)               │
│    def _register_tests(self):                               │
│        self._tests["s3_encryption"] = S3EncryptionTest      │
└───────────────────┬─────────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────┐
│ 3. RÉCUPÉRATION (scan.py ligne 318)                        │
│    registry = TestRegistry()                                │
│    test_ids = registry.get_test_ids()  # 40 tests          │
└───────────────────┬─────────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────┐
│ 4. EXÉCUTION (runner.py ligne 156-210)                     │
│    runner.run_tests(test_ids, parallel=False)              │
└─────────────────────────────────────────────────────────────┘
```

### 3.2 Classe de Base des Tests

**`complio/tests_library/base.py`** - Architecture Excellente pour Plugins

```python
class ComplianceTest(ABC):
    """Abstract base class for compliance tests."""

    def __init__(
        self,
        test_id: str,
        test_name: str,
        description: str,
        control_id: str,      # Ex: "A.8.2" pour ISO 27001
        connector: AWSConnector,
        region: Optional[str] = None,
        scope: str = "regional",
    ) -> None:
        self.test_id = test_id
        self.test_name = test_name
        self.description = description
        self.control_id = control_id  # ⚠️ IMPORTANT pour multi-framework
        # ...

    @abstractmethod
    def execute(self) -> TestResult:
        """Execute the compliance test."""
        pass
```

**Points Forts**:
- ✅ Interface bien définie et stable
- ✅ `control_id` flexible (peut être "A.8.2" pour ISO, "164.308(a)(1)" pour HIPAA, etc.)
- ✅ Séparation claire entre métadonnées et logique
- ✅ Système de scope (global/regional) déjà en place

**Exemple de Test ISO 27001**:

```python
class S3EncryptionTest(ComplianceTest):
    def __init__(self, connector: AWSConnector) -> None:
        super().__init__(
            test_id="s3_encryption",
            test_name="S3 Bucket Encryption Check",
            description="Verify all S3 buckets have default encryption enabled",
            control_id="A.10.1.1",  # ISO 27001 control
            connector=connector,
            scope="global",
        )

    def execute(self) -> TestResult:
        # Logique de test...
        result = TestResult(
            test_id=self.test_id,
            test_name=self.test_name,
            status=TestStatus.PASSED,
            passed=True,
            score=100.0,
        )
        return result
```

---

## 4. Flow d'Exécution d'un Scan

### 4.1 Diagramme Complet

```
┌──────────────────────────────────────────────────────────────────────┐
│ USER: $ complio scan --region us-east-1                             │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ CLI (scan.py ligne 151-560)                                         │
│ ┌──────────────────────────────────────────────────────────────┐   │
│ │ 1. Validation des arguments (ligne 44-90)                    │   │
│ │    - Validation région, profile                              │   │
│ └──────────────────────────────────────────────────────────────┘   │
│ ┌──────────────────────────────────────────────────────────────┐   │
│ │ 2. ⚠️ LICENSING GATE (ligne 205-221)                         │   │
│ │    validator = LicenseValidator()                            │   │
│ │    validator.require_feature("scanning", "early_access")     │   │
│ │    ❌ Si échec → click.Abort()                               │   │
│ └──────────────────────────────────────────────────────────────┘   │
└────────────────────────────┬─────────────────────────────────────────┘
                             │ ✅ License OK
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ TEST DISCOVERY (scan.py ligne 305-320)                              │
│ ┌──────────────────────────────────────────────────────────────┐   │
│ │ registry = TestRegistry()                                     │   │
│ │ test_ids = registry.get_test_ids()  # Retourne 40 IDs        │   │
│ │ ["s3_encryption", "ec2_security_groups", ...]                │   │
│ └──────────────────────────────────────────────────────────────┘   │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ AWS CONNECTION (scan.py ligne 329-348)                              │
│ ┌──────────────────────────────────────────────────────────────┐   │
│ │ connector = AWSConnector(profile, region, password=None)     │   │
│ │ connector.connect()  # Utilise AWS credentials standard      │   │
│ │ account_info = connector.validate_credentials()              │   │
│ └──────────────────────────────────────────────────────────────┘   │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ TEST EXECUTION (scan.py ligne 351-387 → runner.py)                  │
│ ┌──────────────────────────────────────────────────────────────┐   │
│ │ runner = TestRunner(connector, max_workers=4)                │   │
│ │ results = runner.run_tests(test_ids, parallel=False)         │   │
│ │                                                               │   │
│ │ Pour chaque test_id:                                         │   │
│ │   1. test_class = registry.get_test(test_id)                │   │
│ │   2. test_instance = test_class(connector)  # Instanciation │   │
│ │   3. result = test_instance.run()  # Exécution              │   │
│ │   4. results.append(result)                                  │   │
│ └──────────────────────────────────────────────────────────────┘   │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ RESULTS AGGREGATION (runner.py ligne 57-78)                         │
│ ┌──────────────────────────────────────────────────────────────┐   │
│ │ ScanResults:                                                  │   │
│ │   - total_tests: 40                                           │   │
│ │   - passed_tests: 37                                          │   │
│ │   - failed_tests: 3                                           │   │
│ │   - overall_score: 92.5%                                      │   │
│ └──────────────────────────────────────────────────────────────┘   │
└────────────────────────────┬─────────────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ REPORT GENERATION (scan.py ligne 501-524)                           │
│ ┌──────────────────────────────────────────────────────────────┐   │
│ │ generator = ReportGenerator()                                │   │
│ │ generator.save_report(results, output, format)               │   │
│ └──────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────┘
```

### 4.2 Points Critiques Identifiés

#### Point 1: Licensing Gate (scan.py:205-221)
```python
validator = LicenseValidator()
validator.require_feature("scanning", required_tier="early_access")
```
**Impact**: Vérifie la licence AVANT la découverte des tests
**Implication**: Peut bloquer l'accès aux tests premium si licence insuffisante

#### Point 2: Test Discovery (scan.py:305-320)
```python
registry = TestRegistry()
test_ids = registry.get_test_ids()  # ⚠️ Hardcodé actuellement
```
**Impact**: C'est ici qu'il faut injecter la découverte dynamique des plugins

#### Point 3: Test Instantiation (runner.py:212-229)
```python
test_class = self.registry.get_test(test_id)
test_instance = test_class(self.connector)  # ✅ Interface stable
result = test_instance.run()
```
**Impact**: L'interface `ComplianceTest` est déjà flexible pour les plugins

---

## 5. Système de Licensing

### 5.1 Architecture du Licensing

**`complio/licensing/validator.py`** - Système Complet

```python
# Ligne 32-46: DEV MODE (pour tests)
DEV_MODE = os.getenv("COMPLIO_DEV_MODE", "false").lower() == "true"
TEST_LICENSE_KEYS = ["TEST-TEST-TEST-TEST", ...]

# Ligne 61-108: Mapping Tiers → Features
TIER_FEATURES: dict[str, list[str]] = {
    "free": [],  # ⚠️ Aucune feature
    "early_access": [
        "scanning",
        "basic_tests",
        "advanced_tests",
        "markdown_reports",
        "json_reports",
        # ...
    ],
    "pro": [
        # ⚠️ POTENTIEL: Ajouter "premium_frameworks" ici
        "scanning",
        "basic_tests",
        # ...
    ],
    "enterprise": [
        # Toutes les features pro +
        "multi_cloud",
        "soc2_framework",  # ⚠️ Déjà défini mais pas implémenté
        "api_access",
        # ...
    ],
}
```

### 5.2 Validation de Features

```python
def has_feature(self, feature: str) -> bool:
    """Check if a feature is available in the current license tier."""
    if DEV_MODE:
        return True  # Bypass en mode dev

    tier = self.get_current_tier()
    available_features = TIER_FEATURES.get(tier, [])
    return feature in available_features

def require_feature(self, feature: str, required_tier: str = "early_access") -> None:
    """Require a feature, raise exception if not available."""
    if not self.has_feature(feature):
        current_tier = self.get_current_tier()
        raise FeatureNotAvailableError(
            feature=feature,
            current_tier=current_tier,
            required_tier=required_tier
        )
```

### 5.3 Intégration pour Plugins Premium

**Stratégie Proposée**:

1. **Ajouter des features par framework**:
```python
TIER_FEATURES = {
    "pro": [
        "scanning",
        "iso27001_framework",      # ✅ Gratuit (ou inclus pro)
        "hds_framework",            # ⚠️ NOUVEAU: Requis pour tests HDS
        "nist_framework",           # ⚠️ NOUVEAU: Requis pour tests NIST
        "hipaa_framework",          # ⚠️ NOUVEAU: Requis pour tests HIPAA
        # ...
    ],
    "enterprise": [
        # Tous les frameworks inclus
        "iso27001_framework",
        "hds_framework",
        "nist_framework",
        "hipaa_framework",
        "soc2_framework",
        "pci_dss_framework",
        # ...
    ],
}
```

2. **Filtrage des tests par licence**:
```python
# Dans TestRegistry après découverte des plugins
def get_available_test_ids(self, validator: LicenseValidator) -> List[str]:
    """Get test IDs available for current license."""
    all_tests = self.get_test_ids()
    available = []

    for test_id in all_tests:
        test_class = self.get_test(test_id)
        framework = test_class.framework  # Ex: "iso27001", "hds", "nist"
        feature = f"{framework}_framework"

        if validator.has_feature(feature):
            available.append(test_id)

    return available
```

---

## 6. Points d'Injection pour Plugins

### 6.1 Entry Points Python (Solution Recommandée)

**Concept**: Utiliser le mécanisme standard de Python pour la découverte de plugins

#### Package `complio` (Base)

**pyproject.toml**:
```toml
[project.entry-points."complio.frameworks"]
iso27001 = "complio.tests_library:get_iso27001_tests"
```

#### Package `complio-pro` (Plugin Premium)

**pyproject.toml**:
```toml
[project]
name = "complio-pro"
version = "0.1.0"
dependencies = ["complio>=0.1.0"]

[project.entry-points."complio.frameworks"]
hds = "complio_pro.frameworks.hds:get_hds_tests"
nist = "complio_pro.frameworks.nist:get_nist_tests"
hipaa = "complio_pro.frameworks.hipaa:get_hipaa_tests"
```

### 6.2 Nouveau `TestRegistry` avec Découverte Automatique

**`complio/core/registry.py` (REFACTORÉ)**:

```python
import importlib.metadata
from typing import Dict, List, Type, Callable

class TestRegistry:
    """Registry with automatic plugin discovery via entry points."""

    def __init__(self) -> None:
        self._tests: Dict[str, Type[ComplianceTest]] = {}
        self._frameworks: Dict[str, str] = {}  # test_id → framework_name
        self._discover_plugins()

    def _discover_plugins(self) -> None:
        """Discover and load all installed compliance framework plugins."""

        # Découvrir tous les entry points "complio.frameworks"
        entry_points = importlib.metadata.entry_points()

        # Python 3.10+
        if hasattr(entry_points, 'select'):
            framework_eps = entry_points.select(group='complio.frameworks')
        else:
            # Python 3.9
            framework_eps = entry_points.get('complio.frameworks', [])

        for ep in framework_eps:
            framework_name = ep.name  # Ex: "iso27001", "hds", "nist"

            try:
                # Charger la fonction d'enregistrement du framework
                register_func: Callable = ep.load()

                # Appeler la fonction pour obtenir les tests
                # Signature: Dict[str, Type[ComplianceTest]]
                framework_tests = register_func()

                # Enregistrer les tests
                for test_id, test_class in framework_tests.items():
                    self._tests[test_id] = test_class
                    self._frameworks[test_id] = framework_name

                logger.info(
                    "framework_plugin_loaded",
                    framework=framework_name,
                    test_count=len(framework_tests)
                )

            except Exception as e:
                logger.error(
                    "framework_plugin_load_failed",
                    framework=framework_name,
                    error=str(e)
                )

    def get_test_ids_by_framework(self, framework: str) -> List[str]:
        """Get all test IDs for a specific framework."""
        return [
            test_id for test_id, fw in self._frameworks.items()
            if fw == framework
        ]

    def get_available_frameworks(self) -> List[str]:
        """Get list of all loaded frameworks."""
        return list(set(self._frameworks.values()))
```

### 6.3 Structure du Package `complio-pro`

```
complio-pro/
├── pyproject.toml              # Entry points déclarés
├── complio_pro/
│   ├── __init__.py
│   ├── frameworks/
│   │   ├── __init__.py
│   │   ├── hds/
│   │   │   ├── __init__.py    # get_hds_tests()
│   │   │   ├── data_residency.py
│   │   │   ├── audit_trail.py
│   │   │   └── ...
│   │   ├── nist/
│   │   │   ├── __init__.py    # get_nist_tests()
│   │   │   ├── access_control.py
│   │   │   └── ...
│   │   └── hipaa/
│   │       ├── __init__.py    # get_hipaa_tests()
│   │       └── ...
│   └── installer/
│       └── auto_install.py    # Installation automatique
└── README.md
```

**`complio_pro/frameworks/hds/__init__.py`**:
```python
from typing import Dict, Type
from complio.tests_library.base import ComplianceTest
from .data_residency import HDSDataResidencyTest
from .audit_trail import HDSAuditTrailTest
# ... autres imports

def get_hds_tests() -> Dict[str, Type[ComplianceTest]]:
    """Register all HDS compliance tests.

    Entry point for complio plugin system.
    """
    return {
        "hds_data_residency": HDSDataResidencyTest,
        "hds_audit_trail": HDSAuditTrailTest,
        # ... autres tests HDS
    }
```

**`complio_pro/frameworks/hds/data_residency.py`**:
```python
from complio.tests_library.base import ComplianceTest, TestResult, TestStatus
from complio.connectors.aws.client import AWSConnector

class HDSDataResidencyTest(ComplianceTest):
    """HDS Compliance: Data must reside in EU."""

    def __init__(self, connector: AWSConnector) -> None:
        super().__init__(
            test_id="hds_data_residency",
            test_name="HDS Data Residency Check",
            description="Verify data resides only in EU regions (HDS requirement)",
            control_id="HDS-4.2.1",  # ⚠️ Référence HDS au lieu d'ISO
            connector=connector,
            scope="global",
        )

    def execute(self) -> TestResult:
        # Logique spécifique HDS
        # Vérifier que tous les buckets S3 sont dans eu-west-*, eu-central-*, etc.
        result = TestResult(
            test_id=self.test_id,
            test_name=self.test_name,
            status=TestStatus.PASSED,
            passed=True,
            score=100.0,
        )

        # ... implémentation ...

        return result
```

---

## 7. Architecture Proposée

### 7.1 Vue d'Ensemble

```
┌─────────────────────────────────────────────────────────────────┐
│                        COMPLIO CORE                             │
│  ┌───────────────────────────────────────────────────────────┐ │
│  │ TestRegistry (refactoré avec découverte plugins)          │ │
│  │  - _discover_plugins() via entry points                   │ │
│  │  - Charge ISO 27001 (inclus)                              │ │
│  │  - Charge plugins installés (HDS, NIST, HIPAA...)        │ │
│  └───────────────────────────────────────────────────────────┘ │
│  ┌───────────────────────────────────────────────────────────┐ │
│  │ LicenseValidator (étendu)                                 │ │
│  │  - Nouvelles features: hds_framework, nist_framework      │ │
│  │  - Filtrage des tests par licence                         │ │
│  └───────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
                            │
                            │ Entry Points: "complio.frameworks"
                            │
        ┌───────────────────┴────────────────────┐
        │                                        │
┌───────▼────────┐                    ┌─────────▼────────────┐
│  COMPLIO       │                    │  COMPLIO-PRO         │
│  (Package Base)│                    │  (Plugin Premium)    │
├────────────────┤                    ├──────────────────────┤
│ Entry Points:  │                    │ Entry Points:        │
│ iso27001 = ... │                    │ hds = ...            │
│                │                    │ nist = ...           │
│ Tests:         │                    │ hipaa = ...          │
│ - 40 ISO tests │                    │                      │
│                │                    │ Tests:               │
│ Licence:       │                    │ - ~30 tests HDS      │
│ Free/Pro/Ent   │                    │ - ~50 tests NIST     │
└────────────────┘                    │ - ~40 tests HIPAA    │
                                      │                      │
                                      │ Licence requise:     │
                                      │ Pro ou Enterprise    │
                                      └──────────────────────┘
```

### 7.2 Flow de Découverte des Tests

```
┌─────────────────────────────────────────────────────────────┐
│ DÉMARRAGE: complio scan                                    │
└────────────────┬────────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────────┐
│ 1. DÉCOUVERTE DES PLUGINS                                  │
│    registry = TestRegistry()                                │
│    registry._discover_plugins()                             │
│                                                              │
│    Recherche entry points: "complio.frameworks"            │
│    ┌─────────────────────────────────────────────────┐    │
│    │ Trouvés:                                         │    │
│    │ - iso27001 → complio.tests_library               │    │
│    │ - hds → complio_pro.frameworks.hds ✅ INSTALLÉ   │    │
│    │ - nist → complio_pro.frameworks.nist ✅ INSTALLÉ │    │
│    └─────────────────────────────────────────────────┘    │
└────────────────┬────────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────────┐
│ 2. CHARGEMENT DES TESTS                                    │
│    Pour chaque entry point:                                │
│      register_func = ep.load()  # Charge get_xxx_tests()  │
│      tests = register_func()     # Retourne Dict[str, Type]│
│                                                              │
│    Résultat:                                                │
│    ┌─────────────────────────────────────────────────┐    │
│    │ _tests = {                                       │    │
│    │   "s3_encryption": S3EncryptionTest,            │    │
│    │   "ec2_security_groups": EC2SecurityGroupTest,  │    │
│    │   # ... 38 autres tests ISO ...                 │    │
│    │   "hds_data_residency": HDSDataResidencyTest,   │    │
│    │   "hds_audit_trail": HDSAuditTrailTest,         │    │
│    │   # ... 28 autres tests HDS ...                 │    │
│    │   "nist_ac_2": NISTAccessControlTest,           │    │
│    │   # ... 49 autres tests NIST ...                │    │
│    │ }                                                │    │
│    │ Total: 120 tests chargés                        │    │
│    └─────────────────────────────────────────────────┘    │
└────────────────┬────────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────────┐
│ 3. FILTRAGE PAR LICENCE                                    │
│    validator = LicenseValidator()                           │
│    tier = validator.get_current_tier()  # Ex: "pro"        │
│                                                              │
│    Pour chaque test:                                        │
│      framework = _frameworks[test_id]  # "iso27001", "hds"│
│      feature = f"{framework}_framework"                     │
│      if validator.has_feature(feature):                     │
│        available_tests.append(test_id)                      │
│                                                              │
│    Résultat (licence Pro):                                  │
│    ┌─────────────────────────────────────────────────┐    │
│    │ Tests disponibles:                               │    │
│    │ - 40 tests ISO 27001 ✅                          │    │
│    │ - 30 tests HDS ✅                                │    │
│    │ - 50 tests NIST ✅                               │    │
│    │ Total: 120 tests                                 │    │
│    └─────────────────────────────────────────────────┘    │
└────────────────┬────────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────────┐
│ 4. EXÉCUTION                                                │
│    runner.run_tests(available_tests)                        │
└─────────────────────────────────────────────────────────────┘
```

---

## 8. Plan d'Implémentation

### Phase 1: Refactoring du Core (Semaine 1)

#### Tâche 1.1: Modifier `TestRegistry` pour Entry Points
**Fichier**: `complio/core/registry.py`

**Changements**:
1. Supprimer tous les imports hardcodés (lignes 1-69)
2. Implémenter `_discover_plugins()` avec `importlib.metadata`
3. Ajouter `_frameworks: Dict[str, str]` pour tracking
4. Ajouter méthodes:
   - `get_test_ids_by_framework(framework: str)`
   - `get_available_frameworks()`

**Code**:
```python
import importlib.metadata
from typing import Dict, List, Type, Callable
from complio.tests_library.base import ComplianceTest
from complio.utils.logger import get_logger

logger = get_logger(__name__)

class TestRegistry:
    def __init__(self) -> None:
        self._tests: Dict[str, Type[ComplianceTest]] = {}
        self._frameworks: Dict[str, str] = {}
        self._discover_plugins()

    def _discover_plugins(self) -> None:
        """Discover compliance frameworks via entry points."""
        entry_points = importlib.metadata.entry_points()

        if hasattr(entry_points, 'select'):
            framework_eps = entry_points.select(group='complio.frameworks')
        else:
            framework_eps = entry_points.get('complio.frameworks', [])

        for ep in framework_eps:
            framework_name = ep.name
            try:
                register_func = ep.load()
                framework_tests = register_func()

                for test_id, test_class in framework_tests.items():
                    self._tests[test_id] = test_class
                    self._frameworks[test_id] = framework_name

                logger.info(
                    "framework_loaded",
                    framework=framework_name,
                    tests=len(framework_tests)
                )
            except Exception as e:
                logger.error(
                    "framework_load_failed",
                    framework=framework_name,
                    error=str(e)
                )

    # Conserver les méthodes existantes...
    def get_test(self, test_id: str) -> Type[ComplianceTest]:
        if test_id not in self._tests:
            raise KeyError(f"Test '{test_id}' not found")
        return self._tests[test_id]

    def get_test_ids(self) -> List[str]:
        return list(self._tests.keys())

    # Nouvelles méthodes
    def get_test_ids_by_framework(self, framework: str) -> List[str]:
        return [
            tid for tid, fw in self._frameworks.items()
            if fw == framework
        ]

    def get_available_frameworks(self) -> List[str]:
        return list(set(self._frameworks.values()))

    def get_framework_for_test(self, test_id: str) -> str:
        return self._frameworks.get(test_id, "unknown")
```

#### Tâche 1.2: Créer Entry Point pour ISO 27001
**Fichier**: `complio/tests_library/__init__.py`

**Créer**:
```python
"""ISO 27001 compliance tests registration."""
from typing import Dict, Type
from complio.tests_library.base import ComplianceTest

# Imports
from complio.tests_library.infrastructure.s3_encryption import S3EncryptionTest
from complio.tests_library.infrastructure.ec2_security_groups import EC2SecurityGroupTest
# ... tous les autres imports ...

def get_iso27001_tests() -> Dict[str, Type[ComplianceTest]]:
    """Register all ISO 27001:2022 compliance tests.

    Entry point for complio plugin system.

    Returns:
        Dictionary mapping test_id to test class
    """
    return {
        "s3_encryption": S3EncryptionTest,
        "ec2_security_groups": EC2SecurityGroupTest,
        "iam_password_policy": IAMPasswordPolicyTest,
        # ... tous les 40 tests ISO ...
        "eventbridge_rules": EventBridgeRulesTest,
    }
```

**Fichier**: `pyproject.toml`

**Ajouter**:
```toml
[project.entry-points."complio.frameworks"]
iso27001 = "complio.tests_library:get_iso27001_tests"
```

#### Tâche 1.3: Ajouter Attribut `framework` aux Tests
**Fichier**: `complio/tests_library/base.py`

**Modifier `ComplianceTest.__init__`**:
```python
def __init__(
    self,
    test_id: str,
    test_name: str,
    description: str,
    control_id: str,
    connector: AWSConnector,
    region: Optional[str] = None,
    scope: str = "regional",
    framework: str = "iso27001",  # ⚠️ NOUVEAU
) -> None:
    # ...
    self.framework = framework
```

### Phase 2: Extension du Licensing (Semaine 1-2)

#### Tâche 2.1: Ajouter Features par Framework
**Fichier**: `complio/licensing/validator.py`

**Modifier `TIER_FEATURES`**:
```python
TIER_FEATURES: dict[str, list[str]] = {
    "free": [],
    "early_access": [
        "scanning",
        "iso27001_framework",  # ✅ Inclus
        "basic_tests",
        "advanced_tests",
        # ...
    ],
    "pro": [
        "scanning",
        "iso27001_framework",   # ✅ Inclus
        "hds_framework",        # ⚠️ NOUVEAU: Requis pour HDS
        "nist_framework",       # ⚠️ NOUVEAU: Requis pour NIST
        "hipaa_framework",      # ⚠️ NOUVEAU: Requis pour HIPAA
        # ...
    ],
    "enterprise": [
        # Tous les frameworks
        "scanning",
        "iso27001_framework",
        "hds_framework",
        "nist_framework",
        "hipaa_framework",
        "soc2_framework",
        "pci_dss_framework",
        # ...
    ],
}
```

#### Tâche 2.2: Filtrage par Licence dans `scan.py`
**Fichier**: `complio/cli/commands/scan.py`

**Modifier après ligne 318**:
```python
# AVANT (ligne 318)
registry = TestRegistry()
test_ids = registry.get_test_ids()

# APRÈS
registry = TestRegistry()
validator = LicenseValidator()

# Filtrer les tests par licence
all_test_ids = registry.get_test_ids()
available_test_ids = []

for test_id in all_test_ids:
    framework = registry.get_framework_for_test(test_id)
    feature = f"{framework}_framework"

    if validator.has_feature(feature):
        available_test_ids.append(test_id)
    else:
        logger.debug(
            "test_filtered_by_license",
            test_id=test_id,
            framework=framework,
            required_feature=feature
        )

test_ids = available_test_ids
output_helper.info(
    f"Running {len(test_ids)} tests "
    f"(frameworks: {', '.join(registry.get_available_frameworks())})"
)
```

### Phase 3: Création du Package `complio-pro` (Semaine 2-3)

#### Tâche 3.1: Structure du Projet
```bash
mkdir -p complio-pro/complio_pro/frameworks/{hds,nist,hipaa}
cd complio-pro
```

#### Tâche 3.2: Configuration `pyproject.toml`
**Fichier**: `complio-pro/pyproject.toml`

```toml
[project]
name = "complio-pro"
version = "0.1.0"
description = "Premium compliance frameworks for Complio (HDS, NIST, HIPAA)"
authors = [
    {name = "Complio Team", email = "team@compl.io"}
]
dependencies = [
    "complio>=0.1.0",  # Dépendance sur le core
]
requires-python = ">=3.11"
license = {text = "Proprietary"}

[project.entry-points."complio.frameworks"]
hds = "complio_pro.frameworks.hds:get_hds_tests"
nist = "complio_pro.frameworks.nist:get_nist_tests"
hipaa = "complio_pro.frameworks.hipaa:get_hipaa_tests"

[build-system]
requires = ["setuptools>=61.0"]
build-backend = "setuptools.build_meta"
```

#### Tâche 3.3: Implémentation Framework HDS
**Fichier**: `complio-pro/complio_pro/frameworks/hds/__init__.py`

```python
from typing import Dict, Type
from complio.tests_library.base import ComplianceTest

from .data_residency import HDSDataResidencyTest
from .audit_trail import HDSAuditTrailTest
from .backup_encryption import HDSBackupEncryptionTest
# ... imports des ~30 tests HDS

def get_hds_tests() -> Dict[str, Type[ComplianceTest]]:
    """Register all HDS (Hébergement de Données de Santé) compliance tests.

    HDS certification requirements for healthcare data hosting in France.

    Returns:
        Dictionary of test_id → test_class mappings
    """
    return {
        "hds_data_residency": HDSDataResidencyTest,
        "hds_audit_trail": HDSAuditTrailTest,
        "hds_backup_encryption": HDSBackupEncryptionTest,
        # ... ~27 autres tests HDS
    }
```

**Fichier**: `complio-pro/complio_pro/frameworks/hds/data_residency.py`

```python
from complio.tests_library.base import (
    ComplianceTest,
    TestResult,
    TestStatus,
    Severity,
)
from complio.connectors.aws.client import AWSConnector

class HDSDataResidencyTest(ComplianceTest):
    """HDS Data Residency: All data must be stored in EU regions.

    HDS Requirement 4.2.1: Healthcare data must reside within European Union.
    """

    def __init__(self, connector: AWSConnector) -> None:
        super().__init__(
            test_id="hds_data_residency",
            test_name="HDS Data Residency Check",
            description="Verify all healthcare data is stored in EU regions only",
            control_id="HDS-4.2.1",
            connector=connector,
            scope="global",
            framework="hds",  # ⚠️ IMPORTANT
        )

    def execute(self) -> TestResult:
        result = TestResult(
            test_id=self.test_id,
            test_name=self.test_name,
            status=TestStatus.PASSED,
            passed=True,
            score=100.0,
        )

        # Liste des régions EU autorisées
        EU_REGIONS = {
            "eu-west-1", "eu-west-2", "eu-west-3",
            "eu-central-1", "eu-north-1", "eu-south-1"
        }

        try:
            s3_client = self.connector.get_client("s3")

            # Vérifier tous les buckets S3
            response = s3_client.list_buckets()
            buckets = response.get("Buckets", [])

            non_compliant_count = 0

            for bucket in buckets:
                bucket_name = bucket["Name"]
                result.resources_scanned += 1

                # Obtenir la région du bucket
                try:
                    location = s3_client.get_bucket_location(Bucket=bucket_name)
                    region = location.get("LocationConstraint") or "us-east-1"

                    # Vérifier si dans EU
                    if region not in EU_REGIONS:
                        non_compliant_count += 1

                        finding = self.create_finding(
                            resource_id=bucket_name,
                            resource_type="s3_bucket",
                            severity=Severity.CRITICAL,
                            title="S3 bucket outside EU (HDS violation)",
                            description=f"Bucket '{bucket_name}' is located in '{region}' "
                                      f"which is outside European Union. HDS requires all "
                                      f"healthcare data to reside within EU borders.",
                            remediation=(
                                f"Migrate bucket '{bucket_name}' to an EU region:\n"
                                f"1. Create new bucket in EU region (e.g., eu-west-3)\n"
                                f"2. Copy all objects to new bucket\n"
                                f"3. Update application to use new bucket\n"
                                f"4. Delete old bucket\n\n"
                                f"Allowed EU regions: {', '.join(sorted(EU_REGIONS))}"
                            )
                        )
                        result.add_finding(finding)

                except Exception as e:
                    self.logger.error("bucket_location_check_failed", bucket=bucket_name, error=str(e))

            # Calculer le score
            if len(buckets) > 0:
                result.score = ((len(buckets) - non_compliant_count) / len(buckets)) * 100
                result.passed = non_compliant_count == 0

            result.status = TestStatus.PASSED if result.passed else TestStatus.FAILED

        except Exception as e:
            self.logger.error("hds_data_residency_test_error", error=str(e))
            result.status = TestStatus.ERROR
            result.passed = False
            result.score = 0.0
            result.error_message = str(e)

        return result
```

### Phase 4: Installation Automatique (Semaine 3-4)

#### Tâche 4.1: Modifier `activate.py` pour Installation
**Fichier**: `complio/cli/commands/activate.py`

**Ajouter après ligne 51** (après validation):
```python
# Après: license_info = validator.activate(license_key)

# Installation automatique de complio-pro si licence premium
if license_info.tier in ["pro", "enterprise"]:
    console.print("\n📦 Checking premium frameworks installation...", style="cyan")

    try:
        import importlib.util
        spec = importlib.util.find_spec("complio_pro")

        if spec is None:
            # complio-pro n'est pas installé
            console.print("⚠️ Premium frameworks not installed", style="yellow")
            console.print("Installing complio-pro...", style="cyan")

            import subprocess
            result = subprocess.run(
                ["pip", "install", "complio-pro"],
                capture_output=True,
                text=True
            )

            if result.returncode == 0:
                console.print("✅ complio-pro installed successfully!", style="green")
                console.print("\nAvailable frameworks:", style="bold")
                console.print("  • ISO 27001 (40 tests)")
                console.print("  • HDS (30 tests)")
                console.print("  • NIST 800-53 (50 tests)")
                console.print("  • HIPAA (40 tests)")
            else:
                console.print(
                    f"❌ Failed to install complio-pro: {result.stderr}",
                    style="red"
                )
        else:
            console.print("✅ Premium frameworks already installed", style="green")

    except Exception as e:
        logger.error("pro_installation_failed", error=str(e))
        console.print(
            f"⚠️ Could not install premium frameworks: {str(e)}",
            style="yellow"
        )
```

#### Tâche 4.2: Commande `complio frameworks`
**Fichier**: `complio/cli/commands/frameworks.py` (NOUVEAU)

```python
"""List available compliance frameworks."""
import click
from rich.console import Console
from rich.table import Table

from complio.core.registry import TestRegistry
from complio.licensing.validator import LicenseValidator

@click.command()
def frameworks() -> None:
    """List all available compliance frameworks and their status."""
    console = Console()
    registry = TestRegistry()
    validator = LicenseValidator()

    # Obtenir tous les frameworks
    all_frameworks = registry.get_available_frameworks()

    # Créer tableau
    table = Table(title="Available Compliance Frameworks", show_header=True)
    table.add_column("Framework", style="cyan")
    table.add_column("Tests", justify="right", style="magenta")
    table.add_column("Status", style="bold")
    table.add_column("License Required", style="yellow")

    for framework in sorted(all_frameworks):
        test_ids = registry.get_test_ids_by_framework(framework)
        test_count = len(test_ids)

        # Vérifier licence
        feature = f"{framework}_framework"
        has_access = validator.has_feature(feature)

        status = "✅ Available" if has_access else "🔒 Locked"

        # Déterminer licence requise
        if framework == "iso27001":
            required = "Free"
        elif framework in ["hds", "nist", "hipaa"]:
            required = "Pro"
        else:
            required = "Enterprise"

        table.add_row(
            framework.upper(),
            str(test_count),
            status,
            required
        )

    console.print(table)

    # Afficher message si certains frameworks sont locked
    current_tier = validator.get_current_tier()
    locked_frameworks = [
        fw for fw in all_frameworks
        if not validator.has_feature(f"{fw}_framework")
    ]

    if locked_frameworks:
        console.print(
            f"\n💡 Upgrade to Pro or Enterprise to unlock: {', '.join(locked_frameworks)}",
            style="yellow"
        )
        console.print("   Run: complio activate --license-key YOUR-KEY", style="dim")
```

**Ajouter dans `complio/cli/main.py`**:
```python
from complio.cli.commands.frameworks import frameworks

# Dans la fonction cli()
cli.add_command(frameworks)
```

### Phase 5: Tests & Documentation (Semaine 4)

#### Tâche 5.1: Tests Unitaires
**Fichier**: `tests/test_plugin_system.py`

```python
import pytest
from complio.core.registry import TestRegistry
from complio.licensing.validator import LicenseValidator

def test_iso27001_framework_loaded():
    """Test that ISO 27001 framework is loaded by default."""
    registry = TestRegistry()

    # Vérifier que le framework ISO est présent
    frameworks = registry.get_available_frameworks()
    assert "iso27001" in frameworks

    # Vérifier le nombre de tests ISO
    iso_tests = registry.get_test_ids_by_framework("iso27001")
    assert len(iso_tests) == 40

def test_plugin_discovery():
    """Test that plugins are discovered via entry points."""
    registry = TestRegistry()

    # Au minimum ISO 27001 doit être chargé
    assert len(registry.get_test_ids()) >= 40

def test_license_filtering():
    """Test that tests are filtered based on license."""
    registry = TestRegistry()
    validator = LicenseValidator()

    # Simuler licence free
    # (nécessite mock de validator.get_current_tier())

    # Tests ISO doivent être disponibles
    assert validator.has_feature("iso27001_framework")

def test_framework_for_test():
    """Test getting framework for a specific test."""
    registry = TestRegistry()

    framework = registry.get_framework_for_test("s3_encryption")
    assert framework == "iso27001"
```

#### Tâche 5.2: Documentation
**Fichier**: `docs/PLUGINS.md`

```markdown
# Système de Plugins Complio

## Vue d'Ensemble

Complio utilise un système de plugins basé sur les **Python Entry Points** pour permettre l'extension avec des frameworks de conformité premium.

## Frameworks Disponibles

### Gratuits
- **ISO 27001:2022** - 40 tests (inclus dans `complio`)

### Premium (requiert licence Pro/Enterprise)
- **HDS** - 30 tests (Hébergement de Données de Santé - France)
- **NIST 800-53** - 50 tests (US Federal)
- **HIPAA** - 40 tests (Healthcare - US)

## Installation

### Installation Standard
```bash
pip install complio
```

### Installation avec Frameworks Premium
```bash
pip install complio complio-pro
```

### Installation Automatique lors de l'Activation
```bash
complio activate --license-key YOUR-PRO-LICENSE
# Installe automatiquement complio-pro si licence Pro/Enterprise
```

## Utilisation

### Lister les Frameworks
```bash
complio frameworks
```

### Scanner avec Tous les Frameworks
```bash
complio scan  # Utilise tous les frameworks autorisés par la licence
```

### Scanner un Framework Spécifique
```bash
complio scan --framework iso27001
complio scan --framework hds
```

## Développer un Plugin

### Structure du Plugin

```
my-compliance-plugin/
├── pyproject.toml
└── my_plugin/
    └── frameworks/
        └── my_framework/
            ├── __init__.py       # get_my_framework_tests()
            └── test_example.py
```

### pyproject.toml

```toml
[project.entry-points."complio.frameworks"]
my_framework = "my_plugin.frameworks.my_framework:get_my_framework_tests"
```

### Fonction d'Enregistrement

```python
# my_plugin/frameworks/my_framework/__init__.py
from typing import Dict, Type
from complio.tests_library.base import ComplianceTest
from .test_example import MyExampleTest

def get_my_framework_tests() -> Dict[str, Type[ComplianceTest]]:
    return {
        "my_example_test": MyExampleTest,
    }
```

### Implémentation d'un Test

```python
# my_plugin/frameworks/my_framework/test_example.py
from complio.tests_library.base import ComplianceTest, TestResult, TestStatus
from complio.connectors.aws.client import AWSConnector

class MyExampleTest(ComplianceTest):
    def __init__(self, connector: AWSConnector) -> None:
        super().__init__(
            test_id="my_example_test",
            test_name="My Example Test",
            description="Example test for custom framework",
            control_id="MY-FRAMEWORK-1.2.3",
            connector=connector,
            scope="regional",
            framework="my_framework",  # Important!
        )

    def execute(self) -> TestResult:
        result = TestResult(
            test_id=self.test_id,
            test_name=self.test_name,
            status=TestStatus.PASSED,
            passed=True,
            score=100.0,
        )

        # Votre logique de test ici

        return result
```
```

---

## 9. Exemples de Code

### Exemple 1: Utilisation Basique

```bash
# Installation
pip install complio

# Activation avec licence Pro
complio activate --license-key COMPL-XXXX-XXXX-XXXX-XXXX
# → Installe automatiquement complio-pro

# Lister les frameworks
complio frameworks

# Scanner avec tous les frameworks
complio scan
# Output: Running 120 tests (frameworks: iso27001, hds, nist, hipaa)
```

### Exemple 2: Filtrage par Framework

```python
# Dans votre code Python
from complio.core.registry import TestRegistry
from complio.licensing.validator import LicenseValidator

registry = TestRegistry()
validator = LicenseValidator()

# Obtenir tous les frameworks installés
frameworks = registry.get_available_frameworks()
# ['iso27001', 'hds', 'nist', 'hipaa']

# Obtenir les tests pour un framework spécifique
hds_tests = registry.get_test_ids_by_framework("hds")
# ['hds_data_residency', 'hds_audit_trail', ...]

# Vérifier l'accès à un framework
if validator.has_feature("hds_framework"):
    print("HDS framework available!")
else:
    print("Upgrade to Pro for HDS framework")
```

### Exemple 3: Scan Programmatique

```python
from complio.core.registry import TestRegistry
from complio.core.runner import TestRunner
from complio.connectors.aws.client import AWSConnector
from complio.licensing.validator import LicenseValidator

# Configuration
connector = AWSConnector("production", "eu-west-3")
connector.connect()

registry = TestRegistry()
validator = LicenseValidator()

# Filtrer par framework et licence
hds_test_ids = registry.get_test_ids_by_framework("hds")

# Vérifier que l'utilisateur a accès
if validator.has_feature("hds_framework"):
    # Exécuter les tests HDS
    runner = TestRunner(connector)
    results = runner.run_tests(hds_test_ids, parallel=True)

    print(f"HDS Compliance Score: {results.overall_score}%")
    print(f"Tests: {results.passed_tests}/{results.total_tests} passed")
else:
    print("ERROR: HDS framework requires Pro license")
```

---

## 10. Recommandations Finales

### 10.1 Priorités d'Implémentation

**MUST HAVE (MVP)**:
1. ✅ Refactoring `TestRegistry` avec entry points
2. ✅ Création entry point ISO 27001
3. ✅ Extension licensing avec features par framework
4. ✅ Structure de base `complio-pro`

**SHOULD HAVE (V1.0)**:
1. Installation automatique dans `activate.py`
2. Commande `complio frameworks`
3. Tests unitaires complets
4. Documentation développeur

**NICE TO HAVE (V1.1+)**:
1. Interface web pour gestion des frameworks
2. Marketplace de plugins tiers
3. Système de mise à jour automatique
4. Analytics sur utilisation des frameworks

### 10.2 Risques et Mitigations

**Risque 1**: Compatibilité entre versions de `complio` et `complio-pro`
- **Mitigation**: Version pinning strict dans dependencies

**Risque 2**: Performance avec 100+ tests
- **Mitigation**: Optimiser le parallel execution, lazy loading

**Risque 3**: Utilisateurs contournent le licensing
- **Mitigation**: Validation côté serveur lors de `activate`, signature des résultats

### 10.3 Prochaines Étapes

1. **Valider l'approche** avec l'équipe technique
2. **Créer une branche** `feature/plugin-system`
3. **Implémenter Phase 1** (refactoring registry)
4. **Tests** sur environnement de développement
5. **Implémenter Phase 2** (licensing)
6. **Créer `complio-pro`** avec 1-2 tests HDS de démo
7. **Tests end-to-end**
8. **Documentation**
9. **Release Beta**

---

## Annexes

### Annexe A: Comparaison des Approches

| Approche | Avantages | Inconvénients |
|----------|-----------|---------------|
| **Entry Points** (recommandée) | Standard Python, automatique, propre | Nécessite package install |
| **Import dynamique** | Flexible, pas de package | Complexe, erreur-prone |
| **Fichiers de config** | Simple | Pas standard, maintenance |
| **Hooks directory** | Facile pour utilisateurs | Sécurité, validation |

### Annexe B: Ressources

- [Python Entry Points Documentation](https://packaging.python.org/en/latest/specifications/entry-points/)
- [importlib.metadata](https://docs.python.org/3/library/importlib.metadata.html)
- [Plugin Architectures in Python](https://realpython.com/python-application-layouts/#plugin-architecture)

---

**Document généré le**: 2026-01-18
**Auteur**: Claude (Analyse Architecture)
**Version**: 1.0
