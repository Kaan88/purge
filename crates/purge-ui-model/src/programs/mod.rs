//! The Programs page's models (package UI-MODEL-A): the list rules ([`rules`], `ProgramRules.cs`), the
//! entries with their patches and details ([`entries`], `Inventory.cs`/`ProgramEntries.cs`), the
//! expected-leftovers shapes ([`forecast`], `Forecast.cs`), one list row ([`row`], `ProgramRow.cs`) and
//! the page itself ([`page::ProgramsModel`], the logic of `ProgramsView.xaml.cs`).

pub mod date;
pub mod entries;
pub mod footprint;
pub mod forecast;
pub mod intake;
pub mod overview;
pub mod page;
pub mod row;
pub mod rules;
pub mod strings;

pub use date::{CivilDate, Clock, LocalOffset};
pub use entries::{ProgramEntry, ProgramIcon};
pub use forecast::{
    ForecastLine, ForecastLineKind, ForecastLocation, ForecastVerdict, LeftoverForecast,
    LocationKind,
};
pub use page::{
    BrokerUsers, EngineState, Filter, Filters, PageLayout, ProgramCommand, ProgramsModel,
    ProgramsPageView, ProgramsRequest, SortKey,
};
pub use row::{ChipTone, LeftoverChip, ProgramRow};
pub use rules::{ListColumns, ProgramTab};

#[cfg(test)]
mod tests;
